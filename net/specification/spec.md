# net — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined the
> stack-daemon attach contract; v1.0 locks the boot-time
> kernel-stack scope, interface naming, RSS hash policy,
> stack-daemon trust posture, and multi-stack arbitration.

## 1. Purpose & scope

**Owns:**

- The **frame-ring contract** between `drivers/net/` (frame producer)
  and consumers (userspace daemon, kernel-internal callers).
- **Interface registry** — the list of active network interfaces,
  their MAC/MTU/features, and the caps that gate access.
- **Loopback** — a reference implementation of the contract with no
  hardware, used for tests and local-only traffic.
- **Stack-daemon rendezvous protocol** — how a userspace network
  stack attaches, authenticates (via `capabilities/`), and binds to
  an interface.

**Does NOT own:**

- IP, TCP, UDP, QUIC, TLS — these live in the userspace daemon (or
  a library loaded by consumers). NARF's kernel has no L3/L4 stack.
- Driver-internal RX/TX paths — those are `drivers/net/`.
- Hardware offload choice (TSO, GRO, checksum) — driver negotiates
  with hardware; consumer opts in per-interface via a cap bit.

## 2. Assumptions

- `drivers/net/` exposes interfaces via the contract here.
- `ipc/` Narf-Rings carry frames both directions.
- `capabilities/` mints `Cap<NetIface, R>` where R ∈ {Rx, Tx, Admin}.
- `io/` DMA buffers back RX/TX rings.
- `userspace/` is mature enough to host a stack daemon (Stage 4).

## 3. Public interface

AF_XDP ring pages and UMEM backing are CPU staging memory. Their CPU VMA
APIs return physical frames. `DmaLease::prepare_dma(&DmaDevice)` maps a
quiescent frame before NIC publication; `address()` is then requester-local.
The mapping owns a shared lease token, so failed invalidation keeps both
UMEM and the frame's exclusive reservation pinned. An unmapped lease cannot
publish a physical address under PerDomain mode. CPU-owned XDP clone/copy
segments carry DMA address zero until the destination prepares storage;
Atlantic copies owned segments into its own coherent allocation, preserving
headroom/metadata and holding it through completion.

CPU-owned qdisc, timestamp and raw-socket packet copies use
`io::alloc_staging`; a transmitting device must copy into its scoped pool
or map the pages for its requester. A driver label does not grant DMA
access to stack-owned packet memory.

`Frame::prepare_dma(&DmaDevice)` keeps compatible device storage in place
and otherwise copies initialized payload bytes into the destination's
coherent allocation. `prepare_dma_at(&DmaDevice, offset: u32)` also supplies
the destination's required headroom (for example, a virtio header). Both
return `Result<(), IoError>`, preserve packet metadata, leave the frame
unchanged on failure and never retarget a source mapping. Device submission
must perform this check before publishing a frame address. Recycling
rejects buffers from another requester or CPU allocation domain.
`prepare_dma_in(&DmaDevice, DomainId)` additionally allocates a private copy
with the authorized CPU recipient's label when needed. The module handoff
uses its effective CPU domain; DMA compatibility alone cannot grant the
module access to a foreign CPU label.

`nic_wire::Control<Transport>` provides the RTL8125 control profile to native
and loadable devices. `Transport::request(op, &mut bytes)` holds lifetime and
runtime-power authority; bytes are borrowed for one call, with positive errno
inside the kernel. `nic_protocol` defines the endian-stable version 1 layout.
`NicControl::{fixed_rings,channels_supported,rss_supported,coalesce_supported}` lets the codec
reject unsupported operations and report actual ring maxima. Driver-specific
`set_eee`, `eee_supported_modes` and `eee_tx_lpi_timer` preserve per-driver EEE
rules. `pause_status` reports negotiated pause while settings retain the
configured advertisement. `adaptive_rx` / `set_adaptive_rx` carry
`use_adaptive_rx_coalesce` for a driver whose `coalesce_supported` has that
bit, and `rss_hash_function` the hash `ETHTOOL_GRSSH` reports (Toeplitz unless
the driver says otherwise). `tx_push` / `set_ringparam_push` carry the
transmit push mode of `ETHTOOL_MSG_RINGS` (`tx-push`, `tx-push-buf-len`): one
call takes the ring sizes and the mode, after both passed the codec's limits. Netlink EEE uses the full 64-bit link-mode set, including 2500baseT;
it does not truncate through the older 32-bit ioctl format.

Native NIC extensions live in `net::nic::NicControl`, reached through
`iface::DeviceControl::nic()` / `nic::with_control`. Drivers serialize settings,
ring/channel/RSS changes, diagnostics, flow rules, PHC/timestamp and TSN/MAC
Merge policy, PM and direct UMEM binding. Mutation callers must hold network
administration authority. `net::ethtool` is a bounded (64-KiB) Linux wire codec;
userspace owns permission checks and guarded copies. Unsupported controls
return positive errno, never successful no-ops. `NicControl::set_nvm`
implements ETHTOOL_SETEEPROM (0x0c): igc writes shadow RAM via SRWR and
updates the NVM checksum plus the flash commit; drivers without NVM write
support refuse with -EOPNOTSUPP, and a bad EEPROM magic fails with -EFAULT.

SR-IOV rides the same surface as Linux's `sriov_numvfs` write (the PF
driver's `.sriov_configure`): `NicControl::sriov_num_vfs` /
`set_sriov_num_vfs` (0 disables). Enable runs the PCI SR-IOV capability
half first and the device-side VF allocation second, rolling the bus half
back when the device half fails; disable tears the device half down before
the bus half. igb implements it (1..=7 VFs, MSI-X required, resize refused
while enabled — disable first); drivers without SR-IOV keep the default
-EOPNOTSUPP.

The ethtool surface mirrors Linux `igc_ethtool_ops`: `msglevel` /
`set_msglevel` (`GMSGLVL` / `SMSGLVL`), `priv_flags` / `set_priv_flags` /
`priv_flag_names` (`GPFLAGS` / `SPFLAGS`, `GSTRINGS` sset 2, `GDRVINFO`
`n_priv_flags`), `rxfh_fields` / `set_rxfh_fields` (`GRXFH` / `SRXFH`,
RXH-bit fields per flow type) plus the legacy 128-entry RXFH indirection
(`GRXFHINDIR` / `SRXFHINDIR`), `mm_stats` (the `MM_GET` stats nest when
`ETHTOOL_FLAG_STATS` is set), `registers_version` (the `GREGS` version
word, `(2 << 24) | (revision << 16) | device_id` for igc), and
`check_coalesce` (the Linux `set_coalesce` usecs rule: reject > 10000, 2,
and 4..9; non-usecs fields are ignored). `GDRVINFO` also carries the
driver firmware version. The `GREGS` dump is the 740-word Linux igc
layout, with statistics words taken from the accumulated counters (never
a live clear-on-read register), and `statistics()` appends the Linux
global, net and per-queue statistic names after the driver's own names.
Link ksettings masks are `__ETHTOOL_LINK_MODE_MASK_NU32` = 4 u32 words
(`ETHTOOL_LINK_MODE_MASK_NBITS` = 125, Linux 7.4; `u128` in
`LinkKsettings` / `LinkKsettingsSet`): a GLINKSETTINGS / SLINKSETTINGS
request is the 48-byte base plus 48 bytes of masks (supported at 48,
advertising at 64, lp_advertising at 80) when `link_mode_masks_nwords` is
4, the base alone otherwise. A GLINKSETTINGS with another word count gets a
cleared base with nwords -4 and success (`ethtool_get_link_ksettings`
handshake); a successful one clears every field the driver does not fill;
SLINKSETTINGS with another count is -EINVAL. Netlink LINKMODES / EEE
bitsets and `ETH_SS_LINK_MODES` carry all 125 `link_mode_names`. In the
igc-shaped answer advertising carries TP always and speeds / Pause /
Asym_Pause only while autoneg is on, and a set must advertise a subset of
supported modes. `GSSET_INFO` queries each
requested set independently; feature strings also work without driver controls.
`GPERMADDR`, NVM writes and full RXNFC fields use native hooks.

Both ioctl and Generic Netlink expose feature names and HW/wanted/active
bitmaps. `GFEATURES` / `SFEATURES` use 32-bit blocks and preserve Linux's
nonnegative UNSUPPORTED/WISH result flags. The block count is
`ETHTOOL_DEV_FEATURE_WORDS` = 2 (Linux 7.4's 64 feature bits in a `u64`
`netdev_features_t`): GFEATURES reports 2 and copies `min(user count, 2)`
blocks with `never_changed` = `NETIF_F_NEVER_CHANGE` (VLAN_CHALLENGED, bit
10); SFEATURES with any other count is -EINVAL (`ethtool_set_features`), and
a SFEATURES / FEATURES_SET `valid` mask naming bit 10 (outside
`NETIF_F_ETHTOOL_BITS`) is -EINVAL. `GFLAGS` / `SFLAGS` expose the VLAN
insertion policy. Feature changes select the kernel stack's checksum, VLAN and
TSO requests through `iface::offloads`; they preserve the hardware capabilities
and wanted policy across reinitialization. They do not reprogram the silicon
or override an explicit native frame's `TxMeta`. TSO requires TX checksum and
the contract's coupled IPv4/IPv6 TSO capability. Software GRO can only be enabled
on interfaces whose driver has already opted into the poll-completion flush
contract. Unsupported features remain unavailable; SG/software GSO are not
invented from the hardware TSO capability.

Netlink sets follow the `ethnl_set_*` `mod` logic: DEBUG_SET, PRIVFLAGS_SET and
WOL_SET (with SOPASS, which needs `WAKE_MAGICSECURE` in `supported`) make no
driver call for an unchanged value; LINKMODES_SET takes AUTONEG / OURS / SPEED /
DUPLEX (raw u8 values) / MASTER_SLAVE_CFG (an invalid value or, since NARF
devices report MASTER_SLAVE_CFG_UNSUPPORTED, any value is -EOPNOTSUPP) / LANES
(1..8 else -ERANGE, a power of two else -EINVAL, -EOPNOTSUPP with autoneg off
unless the driver has `cap_link_lanes_supported`), and with autoneg on and
SPEED / DUPLEX / LANES but no OURS it advertises exactly the supported modes
matching them (`ethnl_auto_linkmodes` over Linux's `link_mode_params`). The
request starts from the driver's `LinkKsettings::lanes`, applies LANES (a change
is `mod`), and with autoneg off and no LANES clears a nonzero count; the result
reaches `set_link_ksettings` as `LinkKsettingsSet::lanes` (the ioctls send 0).
LINKMODES_GET reports LANES only when nonzero for a driver with
`NicControl::cap_link_lanes_supported()` (default false; no NARF driver sets it,
as Linux Atlantic / igc do not).

Change notifications follow `ethtool_notify` (`ethnl_default_notify`): the
family has the "monitor" multicast group (`ETHNL_MCGRP_MONITOR`, NARF group
50), and `ethtool::ethtool_notify(name, cmd)` sends `cmd`
(`ETHTOOL_MSG_{LINKINFO,LINKMODES,DEBUG,WOL,FEATURES,PRIVFLAGS,RINGS,CHANNELS,
COALESCE,PAUSE,EEE,MM}_NTF` = 3, 5, 8, 10, 13, 15, 17, 19, 21, 23, 25, 43)
with the matching GET reply's attributes (device header, compact bitsets) to
it in the device's namespace. A netlink set that changed something notifies
its `set_ntf_cmd` (COALESCE_SET and MM_SET now also skip the driver when
nothing changes, `!mod`); `ethtool::dev_ethtool` — the `SIOCETHTOOL` entry —
notifies as `net/ethtool/ioctl.c` does (SSET / SLINKSETTINGS: LINKINFO +
LINKMODES; SWOL and SCHANNELS only when they change something; SMSGLVL,
SCOALESCE, SRINGPARAM, SPAUSEPARAM, SPFLAGS, SEEE); NETDEV_FEAT_CHANGE sends
FEATURES_NTF (`ethnl_netdev_event`). Not sent: RSS_NTF and the
PLCA / module / cable-test / PSE notifications (no NARF GET for them).

Generic Netlink supports string sets, link information/modes/state, debug, WOL,
features, private flags, rings, channels, coalescing, pause, EEE and timestamp
information, plus MAC Merge (Linux command IDs 42/43, reply 42). Compact and
verbose bitsets share the ioctl/native state. Mutations validate attributes
before applying changes and require namespace administration or a matching
delegated interface handle. Dumps filter by the socket's network namespace.
Linux standardized `STATS_GET` groups and hardware operations without a native
implementation return EOPNOTSUPP; vendor counters remain available via GSTATS.
Live interfaces without a device hook return EOPNOTSUPP, absent interfaces
return ENODEV. Timestamp capability claims come from `NicControl::timestamp_info`;
a generic control defaults to software timestamping and never inherits I225 PHC
capabilities. Link queries require both administrative up and physical carrier.

`netdev_printk` is Linux's driver message surface: the `NETIF_MSG_*` classes,
`netif_msg_<class>(msg_enable)`, `netif_msg_init`, the `netdev_err!` /
`netdev_warn!` / `netdev_notice!` / `netdev_info!` / `netdev_dbg!` macros
(`__netdev_printk`: `"<driver> <bus> <ifname>: …"` when driver info with a bus
address is published, `"<ifname>: …"` otherwise; `netdev_dbg` is off until
`set_netdev_debug(true)`, Linux dynamic debug) and `netif_err!` / `netif_warn!`
/ `netif_info!` / `netif_dbg!(msg_enable, class, name, …)` (`netif_level`).
GDRVINFO reports the kernel release as `version` when the driver gives none
(`ethtool_get_drvinfo`).

#### 3.0a Per-driver ethtool hooks (beyond igc)

Every hook below has a default that keeps the igc behaviour above (or
refuses with -EOPNOTSUPP), so existing implementers need no change.

- **Link modes.** The native bitmap in `LinkSettings::advertised`,
  `supported_link_modes()`, `eee_supported()` and `EeeStatus` is
  `LINK_10_HALF`(0) `LINK_10_FULL`(1) `LINK_100_HALF`(2) `LINK_100_FULL`(3)
  `LINK_1000_FULL`(4) `LINK_2500_FULL`(5) `LINK_5000_FULL`(6)
  `LINK_10000_FULL`(7) `LINK_1000_HALF`(8). `link_modes_to_ethtool` /
  `link_modes_from_ethtool` map it onto `ETHTOOL_LINK_MODE_*` bits (0..=5,
  12, 47, 48); legacy GSET/SSET/GEEE carry the low 32 bits, GLINKSETTINGS
  and netlink LINKMODES/EEE the full 125-bit (`u128`) mask. Legacy SSET ignores modes the device
  cannot run (`igc`/`aq_nic_set_link_ksettings` do).
- **`link_ksettings() -> LinkKsettings`** (Linux `get_link_ksettings`):
  supported / advertising / lp_advertising as raw link-mode bits, port
  (`PORT_TP`/`PORT_FIBRE`), autoneg, speed, duplex, `lanes` — returned verbatim by
  GLINKSETTINGS, GSET (low 32 bits) and netlink LINKINFO/LINKMODES. The
  default (`Err(95)`) builds the igc reply from `settings()`.
- **Per-op set hooks** (one per Linux `ethtool_ops` set member, each
  called on every request after the Linux core's own checks, as
  `net/ethtool/ioctl.c` does): `set_link_ksettings(&LinkKsettingsSet)`
  (SSET via `convert_legacy_settings_to_link_ksettings`: nonzero
  maxtxpkt/maxrxpkt -EINVAL; SLINKSETTINGS: wrong mask word count or
  nonzero master-slave cfg/state -EINVAL; the request carries speed,
  duplex, port, phy address, autoneg, mdio, MDI-X and the three masks,
  `legacy` for SSET), `set_wol(WolInfo { supported, wolopts, sopass })`
  (`ethtool_set_wol`: a mode outside `supported` -EINVAL, unchanged
  wolopts + sopass return 0 without a call), `set_ringparam(RingParam)`
  (counts above the reported maxima, any mini/jumbo count -EINVAL),
  `set_pauseparam(Pause)`, `set_eee(KeeeSet { advertised, eee_enabled,
  tx_lpi_enabled, tx_lpi_timer })` and `set_rxfh(&RxfhSet { indir, key,
  hfunc, input_xfrm })` (SRXFHINDIR: no table -EOPNOTSUPP, size neither 0
  nor the table's -EINVAL, size 0 installs `ethtool_rxfh_indir_default`;
  SRSSH: reserved bytes -EINVAL, an RSS context -EOPNOTSUPP, `input_xfrm`
  outside {0, SYM_XOR, SYM_OR_XOR, NO_CHANGE} -EINVAL and a transform
  request -EOPNOTSUPP, sizes other than 0 / the device's (indir also
  `ETH_RXFH_INDIR_NO_CHANGE`) -EINVAL, a request changing nothing
  -EINVAL, indir_size 0 resets to the default table; every entry must
  name an RX ring). A successful SRXFHINDIR / SRSSH records Linux's
  `rss_indir_user_size` (0 after a size-0 reset, the table size after a
  user table, unchanged for `ETH_RXFH_INDIR_NO_CHANGE`):
  `ethtool::netif_is_rxfh_configured(name)` / `rss_indir_user_size(name)`
  read it and `ethtool_rxfh_indir_lost(name)` clears it. The gets follow
  `ethtool_get_rxfh_indir` (no table -EOPNOTSUPP, size 0 a query, a
  smaller user size -EINVAL, a larger one the whole table) and
  `ethtool_get_rxfh` (reserved -EINVAL, RSS context -EOPNOTSUPP, sizes
  written back, a size neither 0 nor the device's — including
  `ETH_RXFH_INDIR_NO_CHANGE` — -EINVAL, hfunc Toeplitz, input_xfrm 0).
  `ethtool::execute_ioctl(name, buf) -> Result<u32, (errno, copied)>` is
  the `SIOCETHTOOL` entry: on failure `copied` is the prefix of `buf` the
  Linux handler had already written to the caller (GRSSH's header with the
  device sizes before its size -EINVAL, GRXFHINDIR's size word before its
  short-table -EINVAL), which the ioctl path copies out before returning
  the error; a GRSSH size no device has moves only the header. Each default is the historical commit through
  `set_settings` (SSET drops unsupported modes; SLINKSETTINGS checks the
  advertised modes against the reported supported mask +
  Autoneg/TP/Pause/Asym_Pause and an autoneg of 0/1; SEEE runs
  `check_eee`; SRXFH refuses an hfunc other than NO_CHANGE/TOP with
  -EOPNOTSUPP). Netlink LINKMODES / RINGS / CHANNELS / PAUSE / EEE / WOL
  sets that change nothing return without reaching the driver (`!mod` in
  `ethnl_set_*`).
- **Per-op gets**: `wol() -> WolInfo` (`get_wol`: GWOL, WOL_GET and the
  SWOL comparison — wolopts *and* sopass, as `ethtool_set_wol`),
  `ringparam() -> RingParamInfo` (`get_ringparam`: GRINGPARAM, RINGS_GET,
  SRINGPARAM's maxima incl. mini / jumbo), `pauseparam() -> Pause`
  (`get_pauseparam`), `channels() -> Channels` (`get_channels`). Defaults
  derive them from `settings()` + `bounds()` (`channels()` -EOPNOTSUPP
  without `other_channels`). **SCHANNELS** is `ethtool_set_channels`:
  unchanged counts return 0, counts above the maxima or no RX / TX
  channel -EINVAL, `ethtool_check_max_channel` (the RX count must exceed
  the highest ring of the user-configured RSS table and of every
  non-drop ntuple rule) -EINVAL, `netdev_queue_busy` for every RX / TX
  queue the new counts drop (an AF_XDP socket bound there, copy mode or
  zero copy: `bypass::classifier::xsk_queue_bound(iface, queue)`, Linux
  `xsk_get_pool_from_qid`; NARF has no queue leasing or memory providers)
  -EINVAL, then `set_channels(Channels)` (default
  `igc_ethtool_set_channels` over `set_settings`). Netlink CHANNELS_SET
  reaches the same path.
- **`bounds() -> SettingsBounds`**: max queues, rx/tx `RingBounds`
  (min/max/multiple, `clamp` = Linux `ALIGN(min(max(n,min),max),mult)`),
  coalesce max, RSS key and indirection lengths, link / forced-link modes,
  WoL `supported`, and `other_channels` (`None` = no get/set_channels:
  GCHANNELS/SCHANNELS -EOPNOTSUPP). The codec reports the ring maxima,
  refuses SRINGPARAM above them with -EINVAL (Linux core), sizes
  GRXFHINDIR/GRSSH from the driver's RSS config and reports GWOL
  `supported`. `Settings::validate_with(&bounds)` is the parameterised
  check; `validate(queues, gigabit_only)` is the igc wrapper.
- **EEE**: `eee_supported()` (GEEE `supported`; default the 100/1000-full
  subset of the link modes) and `check_eee(current, enabled, tx_lpi,
  timer)` (SEEE admission; default `igc_ethtool_set_eee`).
- **Coalescing**: `coalesce() -> Coalesce` / `set_coalesce(Coalesce)`
  carry rx/tx usecs and rx/tx max_frames separately (Linux
  `get/set_coalesce`); `coalesce_supported() -> Option<u32>` is
  `supported_coalesce_params` (`ETHTOOL_COALESCE_*`). With a mask, an ioctl
  SCOALESCE carrying a nonzero unsupported field is -EOPNOTSUPP
  (`ethtool_set_coalesce_supported`), a netlink COALESCE_SET carrying an
  unsupported attribute is -EINVAL (`ethnl_set_coalesce_validate`) and
  COALESCE_GET reports only supported attributes. Without one (default)
  rx/tx usecs are reported, other fields ignored, and the value commits as
  `Settings::coalesce_us` via `check_coalesce` + `set_settings`.
- **RX classification (RXNFC)**: `rxnfc_caps() -> RxnfcCaps { max_rules,
  extended, table_size_in_data }` replaces the igc-global
  `MAX_RXNFC_RULES` (still `RxnfcCaps::IGC.max_rules`). `extended` drivers
  get a lossless decode of `ethtool_rx_flow_spec` into
  `FlowRule::spec: Option<FlowSpec>` — `flow_type` with FLOW_EXT /
  FLOW_MAC_EXT / FLOW_RSS kept, `value`/`mask: FlowHeader` (`Ether`,
  `Ip4` = tcp_ip4/usr_ip4, `Ip6` = tcp_ip6/usr_ip6: addresses, ports,
  tos/tclass, l4_4_bytes, ip_ver, proto) and `ext`/`ext_mask:
  FlowExtFields` (h_dest, vlan_etype, vlan_tci, data) — plus
  `FlowRule::drop` for `RX_CLS_FLOW_DISC`; GRXCLSRULE re-encodes the
  stored spec byte for byte. Only unrepresentable requests (a base flow
  type outside ETHER / TCP,UDP,SCTP v4/v6 / IPV4,IPV6(_USER)_FLOW, a
  cookie or location beyond u16) are refused in the codec (-EINVAL); the
  driver validates the rest. `flow_rule(loc)`, `insert_flow_rule(rule)` and
  `delete_flow_rule(loc)` are the per-command hooks (defaults: over
  `flow_rules()` / `set_flow_rules()`, -ENOENT when absent).
  `table_size_in_data` (igc) reports `max_rules` in `data` and resolves
  `RX_CLS_LOC_ANY`; without it CNT/RULE leave `data` alone and ALL reports
  the active-rule count (`aq_get_rxnfc_all_rules`).
- **Driver features** (Linux `hw_features` / `ndo_fix_features` /
  `ndo_set_features`): a driver publishes its toggleable bits and initial
  active set with `iface::set_hw_features(name, hw, active)` (`NETIF_F_*`
  bit numbers = ethtool feature-string index: LRO 15, NTUPLE 38, RXHASH
  39, RXCSUM 40, HW_VLAN_CTAG_RX 8 / FILTER 9, HW_TC 49, ...); they join
  the frame-contract offloads in GFEATURES / netlink FEATURES. Every
  SFEATURES / FEATURES_SET / legacy toggle resolves the wanted set, runs
  `NicControl::fix_features(features) -> u64` and, when the result differs,
  `set_features(features, changed)` with no lock held; an error keeps the
  old active set (WISH reported, as in `__netdev_update_features`).
  `iface::active_features(name)` reads the active set.
- **VLAN membership** (Linux `vlan_vid_add` / `vlan_vid_del` +
  `ndo_vlan_rx_add_vid` / `ndo_vlan_rx_kill_vid`):
  `iface::vlan_vid_add/vlan_vid_del(name, proto, vid)` refcount `(proto,
  vid)`; the first add / last del call `NicControl::vlan_rx_add_vid /
  vlan_rx_kill_vid` while HW_VLAN_CTAG_FILTER (`ETH_P_8021Q`) or
  STAG_FILTER (`ETH_P_8021AD`) is active, and a filter-feature flip pushes
  / drops every registered VID. Pushes and drops walk Linux's `vid_list`
  order, newest VID first (`list_add` in `__vlan_vid_add`); a push error
  kills the VIDs already pushed, most recent first, and is returned by
  `iface::vlan_filter_sync` while the new features stay committed
  (`__netdev_update_features`). While `NicControl::device_present()`
  (Linux `netif_device_present`, default true) is false,
  `vlan_add_rx_filter_info` / `vlan_kill_rx_filter_info` answer -ENODEV
  without calling the driver: `vlan_vid_add` fails and records nothing,
  `vlan_vid_del` still forgets the VID. Callers: the admin up/down path,
  which adds / removes VID 0 on a CTAG-filtering device like the 8021q
  module's NETDEV_UP / NETDEV_DOWN handler, and VLAN devices (`vlan`, §3
  "VLAN devices"), which add their VID on creation and delete it when
  unregistered.
- **mqprio offload** (Linux `ndo_setup_tc(TC_SETUP_QDISC_MQPRIO)`):
  `NicControl::setup_tc_mqprio(&mut Mqprio)` receives `struct
  tc_mqprio_qopt_offload` (num_tc, prio_tc_map[16], hw, count/offset[16],
  mode, shaper, `TC_MQPRIO_F_*` flags, per-TC min/max rate in bytes/s,
  preemptible TCs) from an rtnetlink root `mqprio` qdisc, after
  `mqprio_validate_qopt` / `mqprio_parse_nlattr` checks (num_tc ≤ 16, map
  entries < num_tc, rates only with the bw_rlimit shaper, DCB mode passes
  flags 0). The driver may rewrite count/offset/hw; the result is the
  qdisc state (`iface::mqprio(name) -> Option<(Mqprio, handle)>`) that
  RTM_GETQDISC dumps (`mqprio_dump` layout). RTM_DELQDISC (kind `mqprio`,
  or kind-less on the root while installed) passes the all-zero value
  (`mqprio_disable_offload`). Software mqprio (`hw 0`) is -EOPNOTSUPP:
  NARF has no netdev TC → txq mapping.
- **PHY tunables**: `phy_tunable(id) -> u32` / `set_phy_tunable(id, value)`
  back ETHTOOL_PHY_GTUNABLE / PHY_STUNABLE after the
  `ethtool_phy_tunable_valid` length/type check (DOWNSHIFT, FAST_LINK_DOWN,
  SHORT_CABLE_PRESET u8; EDPD u16 with `ETHTOOL_PHY_EDPD_*`; LPF_BW,
  DSP_EQ_INIT_VALUE u32; anything else -EINVAL).
- **Module EEPROM**: `module_info() -> ModuleInfo { kind, eeprom_len }`
  (ETHTOOL_GMODULEINFO) and `module_eeprom(offset, len) -> Vec<u8>`
  (ETHTOOL_GMODULEEEPROM through `ethtool_get_any_eeprom`: wrap/zero and
  past-`eeprom_len` requests -EINVAL, partial reads continued, an empty read
  -EIO). Netlink MODULE_EEPROM_GET (31, reply 32) applies
  `eeprom_parse_request` and tries `module_eeprom_by_page(i2c, page, bank,
  offset, len)`; its -EOPNOTSUPP default falls back to `module_info` +
  `module_eeprom` with `fallback_set_params` (page n → n·128 + offset,
  SFF-8472 address 0x51 → +256).
- **Identify LED**: `set_phys_id(PhysIdState) -> u32` (Linux `set_phys_id`:
  `Active` returns 0 for a self-blinking device or the blink rate in Hz;
  `On`/`Off`/`Inactive`). `ethtool::phys_id(name, seconds, sleep)` is the
  synchronous `ethtool_phys_id` loop (-EBUSY while a window runs, ON/OFF at
  2·rate, INACTIVE at the end); the ETHTOOL_PHYS_ID ioctl runs `Active` in
  the caller and the window on an executor task, so it returns when the
  window starts (NARF's ioctl path cannot park a task for seconds); a
  0-second window lasts until `ethtool::phys_id_cancel(name)` or the device
  control goes away.
- **Driver info**: `registers_len()` (default `registers().len() * 4`)
  feeds GDRVINFO `regdump_len` and clamps GREGS. The driver name, bus info
  and firmware version come from `iface::set_driver_info` /
  `iface::set_driver_fw_version` (Atlantic `aq_ethtool_get_drvinfo`
  formats `"%u.%u.%u"`); `n_stats` / string set sizes follow
  `statistics()`, so per-queue / PTP / MACsec names may vary per call.
- **Hardware timestamp config**: `hwtstamp_get() -> HwTstampConfig {
  flags, tx_type, rx_filter }` / `hwtstamp_set(HwTstampConfig) ->
  HwTstampConfig` (Linux `ndo_hwtstamp_get/set`; the returned value is the
  configuration in force, e.g. Atlantic coercing PTPv2 filters to
  `HWTSTAMP_FILTER_PTP_V2_EVENT`). `nic::hwtstamp_set(name, cfg)` is
  `dev_set_hwtstamp` (`net_hwtstamp_validate`: unknown flags -EINVAL,
  out-of-enum type/filter -ERANGE) and backs SIOCSHWTSTAMP, whose reply is
  the applied config; `nic::hwtstamp_get` backs SIOCGHWTSTAMP. The defaults
  bridge to the boolean `timestamps()` / `timestamp_config()` pair (TX
  OFF/ON only, any filter → ALL). `timestamp_info()` remains ts_info.
- **MACsec** (`net::macsec`, Linux `drivers/net/macsec.c` +
  `include/net/macsec.h`). *Device*: `macsec::dev` is the MACsec net
  device — rtnl link kind `macsec` (`IFLA_MACSEC_*` with
  `macsec_rtnl_policy`, `macsec_validate_attr`, `macsec_newlink` /
  `macsec_changelink` / `macsec_dellink`, `macsec_fill_info` + `IFLA_LINK`
  in dumps), `ndo_open` / `ndo_stop` through `iface::set_ndo_open_stop` (a
  failed open is the `ip link set up` error), MTU / MAC / rx-flags /
  address-list sync through `DeviceControl` (`macsec_change_mtu` -ERANGE,
  `macsec_set_mac_address`, `macsec_dev_change_rx_flags`,
  `macsec_dev_set_rx_mode`), the software datapath (`macsec_start_xmit` /
  `macsec_encrypt` with GCM-AES-128/256 and XPN through the crypto API's
  `gcm(aes)`: one transform per SA (`macsec_alloc_tfm`) from
  `narf_crypto::api::alloc_aead_sync`, i.e. synchronous implementations
  only (`CRYPTO_ALG_ASYNC` masked, as mac80211 allocates; Linux macsec
  accepts async and parks the skb), each request run to completion with
  no lock held; `macsec_handle_frame` as the lower device's
  `rx_handler`: SecTAG validation, replay window, validation modes,
  `macsec_post_decrypt`, `handle_not_macsec`, the `nosci` path) and the
  counters Linux keeps (per-SA / per-SC / per-SecY, `tstats` packets and
  bytes, `rx_dropped` / `tx_dropped` / `rx_errors`). A device is created
  in the sender's namespace on a real device of that namespace; the genl
  family reaches and dumps only the sender's namespace's devices; a
  changelink that reaches the real device's driver across namespaces is
  `EPERM` (`macsec_changelink_check_netns`; NARF's link ops carry no
  sender credentials, so CAP_NET_ADMIN there is never assumed); a lower
  device moved to another namespace takes its MACsec devices with it.
  `iface::unregister` of a lower device deletes its
  MACsec devices (`macsec_notify(NETDEV_UNREGISTER)`), and `macsec_notify`
  on the netdev notifier chain stacks the lower device's carrier
  (NETDEV_UP / DOWN / CHANGE, `netif_stacked_transfer_operstate`), lowers
  MACsec MTUs (NETDEV_CHANGEMTU) and re-derives offloads
  (NETDEV_FEAT_CHANGE). *Genl*:
  `macsec::genl` registers family `macsec` (id `MACSEC_GENL_ID` = 0x1E,
  resolved by name) with `MACSEC_CMD_GET_TXSC` (dump, `ip macsec show`
  incl. stats) and `ADD/DEL/UPD_RXSC`, `ADD/DEL/UPD_TXSA`,
  `ADD/DEL/UPD_RXSA`, `UPD_OFFLOAD` (`GENL_ADMIN_PERM`), attributes parsed
  as `nla_parse_nested_deprecated` does. *Offload contract*:
  `MacsecOffload` is `struct macsec_ops` — `dev_open/dev_stop`,
  `add/upd/del_secy`, `add/upd/del_rxsc`, `add/upd/del_rxsa`,
  `add/upd/del_txsa` and `get_dev/tx_sc/tx_sa/rx_sc/rx_sa_stats` (filling
  the zeroed `&mut *Stats` they are handed and returning `Result<()>`;
  partial stats alongside an error are allowed; the core drops the
  error), plus `rx_uses_md_dst` (default false; a driver that sets it
  marks each frame it decrypted with `macsec::netif_receive_with_md_dst(sci,
  || receive)`, the `METADATA_MACSEC` dst, and only marked frames are
  diverted, to the SecY with that RX SC), each taking a
  `MacsecContext { iface, offload, secy, rx_sc, sa: SaContext {
  update_pn, assoc_num, key, rx_sa, tx_sa }, live }`. Every op defaults to
  -EOPNOTSUPP (Linux treats a *missing* op as success). Ops run under the
  MACsec configuration lock (`rtnl_lock`), never under a SecY lock, in
  `drivers/net/macsec.c`'s order (`macsec_add_dev` / `macsec_upd_*`;
  `mdo_del_secy` before `mdo_dev_stop` on delete). `set_macsec_offload /
  macsec_offload` keep a per-interface registry (= `macsec_ops`);
  `clear_macsec_offload` withdraws it without running an op (a driver may
  call it under its own lock). `offload mac` also needs
  `NETIF_F_HW_MACSEC` (bit 58, `macsec_check_offload`): while active when
  the driver lists it in its `hw_features`, else fixed on while the ops
  are registered; `offload phy` is -EOPNOTSUPP (no PHY layer).
  *Features* (`macsec_dev_init`, `macsec_fix_features`): the driver-owned
  bits follow the lower device's (`MACSEC_FEATURES`: the CTAG / STAG
  filters; offloaded, `MACSEC_OFFLOAD_FEATURES`: + LRO, RXHASH); an
  offloaded SecY takes the lower checksum offloads and TSO with its
  `max_tso_bytes` (`macsec_inherit_tso_max`), never tag insertion; a
  software one none. The device's `NicControl` is `macsec_fix_features`
  and `macsec_vlan_rx_add_vid` / `_kill_vid` (an offloaded SecY registers a
  VLAN's VID on the lower device); `macsec_update_offload` drops the VLAN
  filters before switching off and pushes them after switching on, rolling
  back on a push error; deleting an offloaded SecY releases its VLANs' VIDs
  below. *Receive*: a decrypted frame goes through the device's GRO
  (`gro_cells_receive`; GRO on from creation), clones and frames an offload
  decrypted through `__netif_rx` / `RX_HANDLER_ANOTHER`, all with the RX
  queue, hash and timestamp kept and, decrypted, `CHECKSUM_NONE`.
  *Live SecY*: `SecY` (sci, netdev name + `uid`, mac, key/icv length,
  validate_frames, xpn, `operational()`, protect_frames,
  replay_protect/window, `TxSc { active, encoding_sa, encrypt, send_sci,
  end_station, scb, sa[4] }`, the `RxSc { sci, active, sa[4] }` list newest
  first) is a view: every clone shares the device's live state — an SA's
  `next_pn()` / `next_pn_halves()` / `set_next_pn()` (`tx_sa->lock`) and
  `active()`, and the SecY's operational flag. `SecYHandle` (from
  `MacsecContext::live`, `secy_by_ifindex(net_ns_id, ifindex)`) is a durable
  reference to the device, as drivers keep `ctx->secy`: `ifindex()`, `netif_running()`,
  `secy()` (a view), `with(f)`, `is_dead()`. `macsec_pn_wrapped(&secy,
  &tx_sa)` is Linux's. Write-backs therefore take effect at once.
  `TxSa::new` / `RxSa::new` build stand-alone SAs (driver fixtures).
  `OffloadedSecY` is an in-kernel caller's MACsec device with `offload
  mac` (`create` = `macsec_newlink` with the SecY's configuration,
  `open`/`stop` = `dev_open`/`dev_close`, `update_secy` = changelink
  (cipher / ICV / SCI changes -EINVAL), the SC/SA requests, stats,
  `destroy` / drop = `macsec_dellink`), with `drivers/net/macsec.c`'s
  request rules: key length = `key_len`, PN attribute length 4 / 8 (XPN),
  PN ≥ 1, XPN needs SSCI + salt, TX SA needs a PN, occupied AN -EBUSY,
  deleting an active SA -EBUSY, duplicate RX SCI on the lower device
  -EEXIST, duplicate SecY SCI -EBUSY, taken name -EEXIST, unknown SC/SA
  -ENODEV, rollback on a driver error. Framework hooks it added:
  `iface::netdev_rx_handler_register` / `_unregister` / `netdev_rx_handler`
  (`NetdevRxHandler = fn(&NetIfaceSnapshot, &mut [u8], &RxMeta,
  Option<u16> /* skb_get_rx_queue */) -> RxHandlerResult`,
  `RxHandlerResult::{Consumed, Pass(window), Exact}`, run after the packet taps),
  `iface::set_sw_netstats` + `dev_sw_netstats_rx_add` / `_tx_add`,
  `iface::note_tx_dropped` / `note_rx_errors` / `note_tx_carrier_errors` /
  `note_collisions` / `note_tx_aborted_errors`, and
  `netlink_route::link_ops` (`RtnlLinkOps`, `rtnl_link_register`,
  `rtnl_link_ops_get`; `RTM_NEWLINK` create / changelink by
  `IFLA_LINKINFO`, `RTM_DELLINK` → the kind's `dellink`, -EOPNOTSUPP for a
  device of no kind).

**Kernel-originated rtnetlink multicasts.** Link changes the kernel makes
on its own, as opposed to the ones a netlink request makes and announces
with its notifications, reach route sockets through
`netlink_route::install_event_sink(RouteEventSink)` (returns the previous
sink; `clear_event_sink` removes it). `RouteEventSink = fn(net_ns_id,
group_mask, message)`. The socket layer installs its sink when a
`NETLINK_ROUTE` socket is created, and queues the message on every route
socket of `net_ns_id` subscribed to the group (Linux `rtnl_notify` →
`netlink_broadcast`). `netlink_route::rtmsg_ifinfo(net_ns_id, name,
msg_type)` builds the current ifinfo of a device that comes or goes and publishes
it to `RTNLGRP_LINK`; `rtmsg_ifinfo_change(net_ns_id, name, changed)` does for one
whose flags `changed`, or 0. `iface` calls that for a driver's carrier change on an
up device, after `NETDEV_CHANGE` (Linux `netif_state_change`), so a listener
such as NetworkManager sees `IFF_LOWER_UP` follow the PHY. The link watch
(`iface_linkwatch.rs`, `net/core/link_watch.c`) says when. A device that can send again, one
on top of another device, and a bond and its slaves are told of at once. So is any other
change when none was for a second; else it waits until that second is over, and a device that
changed several times is told of once, as it is then. `iface::linkwatch_sync_dev(name)` has
it told of before: RTM_GETLINK, ETHTOOL_GLINK and a read of `carrier` do that.
`iface::linkwatch_run_queue()` does it for every device. The carrier itself, the counters and
the routes out of the device follow the driver at once. A carrier change
on a down device is not announced; it shows when the device opens. The counters
(`carrier_changes`, `IFLA_CARRIER_UP_COUNT`, `IFLA_CARRIER_DOWN_COUNT`) count changes
alone: a software device has carrier from its registration, which is none
(`iface::starts_with_carrier`). A bridge keeps that until `br_port_state_selection`
runs, and from then on has carrier while a port forwards. While `proto_down` is set a
device gets no carrier.

There is one message for each change, whoever makes it: `call_netdevice_notifiers`
calls `rtnetlink_event` for every event (`rtnetlink_dev_notifier`), `register` and
`unregister` tell that a device came (`ifi_change` ~0), closed and went,
`try_set_link_state` tells of `IFF_UP` and `IFF_RUNNING` (`netif_open`,
`netif_close_many`), `flags::change` of all the flags at once (`__dev_notify_flags`), and `iface::netdev_state_change` of what has no event. While
`iface::flags::Setup` is held, which takes the RTNL, the devices that register are
quiet (`rtnl_link_initializing`): the first message about one is the `rtmsg_ifinfo`
of whoever makes it. A device that is up or down now is told of before NETDEV_UP or
NETDEV_DOWN is raised (`admin::LinkNotice`), so before what the notifiers make of it: the
addresses, and the devices on top. A driver registers its device
first and sets it up by further calls; while an `iface::DriverSetup` of its task is held,
nobody is told of the device, and dropping it sends the one uevent and the one
`RTM_NEWLINK` (`register_netdev` at the end of a probe). The bus holds one around every
probe; a driver that registers later holds its own.

`enable_zero_copy_tx_context` preserves an owned-frame device cookie alongside
queue-local recycling. `Frame::tx_timing` carries an optional hardware timestamp
cookie, PHC launch time and queue; `RxMeta::timestamp_ns` carries the hardware
receive time. SCTP CRC32c is a separate L4 checksum kind; unsupported drivers
reject it. Native RX dispatch runs XDP once and carries packet timestamps to
AF_PACKET.

**XDP attach (`bypass::xdp_dev`, re-exported by `bypass::classifier`).** Every
interface has Linux's three slots (`dev->xdp_state[XDP_MODE_SKB/DRV/HW]`), each
holding a program or a BPF link's program (`Arc<dyn XdpProgram>`;
`XdpProgram::id()` is `prog->aux->id`, the identity `XDP_FLAGS_REPLACE` and
`IFLA_XDP_PROG_ID` use). `dev_change_xdp_fd(iface, prog, expected, flags)`,
`dev_xdp_attach_link(iface, link_id, prog, flags)`, `dev_xdp_detach_link` and
`bpf_xdp_link_update` are `dev_xdp_attach` / `dev_xdp_install` with Linux's
flag rules, order and errnos (`ClassifyError::Attach { errno, msg }` for the
core's refusals, `ClassifyError::Device(errno)` for the driver's):
`XDP_FLAGS_{UPDATE_IF_NOEXIST,SKB_MODE,DRV_MODE,HW_MODE,REPLACE}`; the default
mode is native when the interface registered an `XdpDevice` (`ndo_bpf`), else
generic; native and generic are exclusive (`-EEXIST`); native / offload
without a driver is `-EOPNOTSUPP`; links and programs do not replace each
other (`-EBUSY`); a device one of whose upper devices (`vlan::upper_devs`,
its VLAN devices) has a program refuses with `-EEXIST` ("Cannot attach when
an upper device already has a program"). All of it, and `register_xdp_device` /
`unregister_xdp_device`, runs under `xdp_rtnl_lock()` (a sleep-pump spin, never
an IRQ-masking lock), held across `ndo_bpf`. `install_xdp` / `remove_xdp`
(`install_xdp_flags`, `remove_xdp_flags`, `install_xdp_link`,
`remove_xdp_link`, `update_xdp_link`) are the capability-checked entries.
Only the generic slot runs in the stack (`classify` → `run_xdp`, no lock held
during the run, IRQs masked); a native program is the driver's, which calls
`bpf_prog_run_xdp(prog, iface, &mut XdpBuff)` (`XdpProgram::run_buff`, counted
like `run_xdp`) — or, when its receive buffers have no XDP headroom,
`bpf_prog_run_xdp_slice(prog, iface, &mut [u8]) -> (XdpAction, len)`
(`XdpProgram::run` over the frame, the staging buffer's headroom for a resizing
program, counted the same) — and keeps the `XdpProgInfo::prog` it was handed — rings may run
a replaced program until they are reallocated, as Linux's `rx_ring->xdp_prog`.
A driver registers `register_xdp_device(iface, Arc<dyn XdpDevice>)`
(`xdp_setup`, `xdp_setup_hw` (default `-EINVAL`), `xdp_xmit(&[XdpFrame],
flags)`, `xdp_features()` → `NETDEV_XDP_ACT_*`, default 0); a native program
still recorded for the name is replayed to a replacement driver, and
`unregister_xdp_device` is `dev_xdp_uninstall` (every slot cleared, links
auto-detached). `rtnl_xdp_attached(iface)` feeds `IFLA_XDP`; rtnetlink
`RTM_SETLINK` takes `IFLA_XDP` (`IFLA_XDP_FD` / `_EXPECTED_FD` / `_FLAGS`,
resolved through the syscall layer's `install_prog_fd_resolver`) and
`RTM_NEWLINK` reports it (`rtnl_xdp_fill`). The `netdev` generic-netlink
family (`netdev_genl`, id 0x1A, groups `mgmt` 40 / `page-pool` 41) answers
`NETDEV_CMD_DEV_GET` do/dump (`netdev_nl_dev_fill`), sends
`DEV_ADD_NTF` / `DEV_DEL_NTF` from the netdev notifier and
`DEV_CHANGE_NTF` when a driver's `xdp_features` change, answers
`NAPI_GET` / `NAPI_SET` for the NAPI instances drivers register
(`napi_add` / `napi_del` / `netif_napi_set_irq`, ids from `MIN_NAPI_ID`;
the config is stored), `QUEUE_GET` for each running device's queues
(`netif_queue_set_napi`, the `XSK` nest for a zero-copy socket), and
`QSTATS_GET` / `PAGE_POOL_GET` / `PAGE_POOL_STATS_GET` for drivers without
`netdev_stat_ops` or page pools; `BIND_RX` / `BIND_TX` / `QUEUE_CREATE`
check their attributes and device, then refuse (`-EOPNOTSUPP`). Every
interface's XDP state is cleared at its unregistration (`dev_xdp_uninstall`
from the `NETDEV_UNREGISTER` notifier), with or without an `ndo_bpf`
driver.

**`xdp_buff` (`bypass::xdp_buff`).** `XdpBuff { hard, data, data_end, frags }`
is `struct xdp_buff` over the driver's buffer (`hard.len()` = `frame_sz`, the
`skb_shared_info` tailroom still reserved for `xdp_data_hard_end`) with
`skb_shared_info` frags (`XdpFrags`, `xdp_buff_has_frags`, `rxq->frag_size`).
`xdp_adjust_head` / `xdp_adjust_tail` / `xdp_load_bytes` / `xdp_store_bytes` /
`xdp_buff_len` are `net/core/filter.c`'s helpers (frag shrink / grow,
`bpf_xdp_pointer` checks) over the parts, shared with `narf-bpf`'s
interpreter; `XdpFrame` is `struct xdp_frame` for `ndo_xdp_xmit`.

`XdpBuff::data_meta` is `xdp->data_meta` (`XdpBuff::prepare(.., meta_valid)`;
`XdpBuff::new` prepares without metadata room, `data_meta = data + 1`),
`xdp_adjust_meta` is `bpf_xdp_adjust_meta`, and `XdpBuff::rx_meta`
(`XdpRxMeta`: `XdpMetaVal` per op — unsupported, no data, or the value) is the
receiving driver's `xdp_metadata_ops` answer for the frame, which the BPF
metadata kfuncs return; `bpf_prog_run_xdp_slice_meta` / `XdpProgram::run_meta`
carry it for the slice entry. `XdpDevice::xdp_rx_metadata_features()`
(`NETDEV_XDP_RX_METADATA_*`) and `xdp_zc_max_segs()` (default 1) feed
`NETDEV_CMD_DEV_GET`. `XdpProgram::dev_bound_uid()` is a device-bound
program's device (`DevUid::raw`): `dev_xdp_install` refuses it on another device ("Program
bound to different device") and in generic mode (`-EINVAL`).

**cpumap (`bypass::cpumap`).** `cpu_map_enqueue(cpu, XdpFrameBuf)` is a
native driver's cpumap redirect: the frame (`-EINVAL` for a CPU past the
online ones) joins CPU `cpu`'s queue (`CPU_MAP_QSIZE` frames; a full queue
returns the frame and counts a drop), and that CPU's cpumap thread — a
normal-class task bound to the CPU — builds the skb from the frame
(`__xdp_build_skb_from_frame`: the receiving device, no checksum verdict,
RX hash, RX queue, VLAN tag or timestamp; the metadata is not carried) and
passes it to the stack. `xdp_frame_copy` builds an owned frame from a lent
one for a driver whose buffers have no XDP headroom. A generic program's
cpumap redirect still continues on the local stack with the skb's fields.

**XSK map (`bypass::xsk`).** An XSK map slot names an AF_XDP socket by its
map id (`xsk_map_id`, resolved by `xsk_by_id` while the socket is open);
`XdpAction::RedirectXsk { id }` is `XDP_REDIRECT` into one, and the receiver
calls `xsk_rcv(id, iface, queue, bytes)` — `__xsk_map_redirect` → `xsk_rcv`
in copy mode: `xsk_rcv_check` (`-ENXIO` unbound, `-EINVAL` another device or
queue, `-ENOSPC` past a chunk), a FILL chunk (`-ENOMEM`), the copy, the RX
descriptor (`-ENOBUFS`); `xsk_generic_rcv(id, net_ns_id, iface, queue, bytes)`
for the stack's generic XDP, where `iface` is the key of a device in
`net_ns_id`. A zero-copy queue publishes its own UMEM buffer to its bound socket
instead.

**Owned `xdp_frame` (`bypass::xdp_frame`).** `XdpFrame<'_>` is a frame lent
for one `ndo_xdp_xmit` call (the target copies). `XdpFrameBuf` is the frame
handed over: `XdpFrameBuf::from_parts(data, frags, XdpFrameInfo, mem_type,
mem)` is `xdp_convert_buff_to_frame` / `xdp_update_frame_from_buff` (`-ENOSPC`
when the headroom less the metadata cannot hold `sizeof(struct xdp_frame)`)
over segments (`XdpFrameSeg { cpu, dma, len }`, the receiving device's DMA
address, mapped as is by a target in the shared DMA space) whose memory `mem`
owns; dropping the frame is `xdp_return_frame` (`__xdp_return` by
`XdpMemType`). `XdpDevice::xdp_xmit_frames(Vec<XdpFrameBuf>, flags) ->
Result<u32, i32>` is `ndo_xdp_xmit` with the frames handed over (a driver
keeps each frame it took until its TX clean; the default lends them to
`xdp_xmit` and returns them all); `xdp_do_flush_frames(target, frames)` is
`bq_xmit_all` for them (frames not taken are returned and counted as XDP send
drops); `xdp_enqueue_multi_frames(targets, frame)` is `dev_map_enqueue_multi`'s
hand-out (`xdpf_clone` for all but the last target, `-EOPNOTSUPP` for a frame
with frags, `-ENOMEM`); `xdpf_clone` copies into a fresh order-0 page.

**Redirect.** A target is a `u32` that `iface::lookup_port` takes: a plain ifindex is
one of the initial namespace, and `DevUid::port()` (its top bit is set) names a device
wherever that is. `iface::redirect_port(key, ifindex)` turns the number of a program
that runs on a frame of the device `key` into one: a device of that device's
namespace (`dev_get_by_index_rcu(dev_net(dev), ifindex)`), else 0.
`XdpFrameBuf::dev_rx` and the ports of a broadcast are such numbers too
(`iface::port_of(key)`). `xdp_do_redirect(ifindex, len, has_frags) -> Result<XdpRedirectTarget,
i32>` is `xdp_do_redirect` for a `bpf_redirect` target: `-EINVAL` for an
unknown ifindex, then `__xdp_enqueue` — `-EOPNOTSUPP` without
`NETDEV_XDP_ACT_NDO_XMIT` in the target's `xdp_features` (a device without an
`XdpDevice` has none; its send hook is never used) or without
`_NDO_XMIT_SG` for a multi-buffer frame, then `xdp_ok_fwd_dev` (`-ENETDOWN`,
`-EMSGSIZE` past MTU + `hard_header_len` + `VLAN_HLEN`); `xdp_do_flush(target,
frames)` is `bq_xmit_all` (frames the driver did not take count as XDP send
drops); `xdp_redirect` / `xdp_redirect_frame` do both; `xdp_do_redirect_multi`
is `dev_map_enqueue_multi` (`is_valid_dst` ports only). The stack's own
(generic XDP) redirect is `xdp_do_generic_redirect` (`-EINVAL`, `xdp_ok_fwd_dev`,
then the target's ordinary transmit, as Linux's `generic_xdp_tx` does). A device of
the type `ARPHRD_NONE` runs programs here alone (`run_xdp`), which have its packets
without a header of the link (`mac_len` 0). Redirected to another device, and from an
AF_XDP socket to such a device (`xsk_generic_xmit`), the data goes out as the program
has it, with nothing taken off or put on.
 Packet timestamp requests remain bound to their sending socket and
interface; completion/error reports wake its error queue.

`Umem::frame_bytes` returns a CPU read guard that excludes DMA for its lifetime.
`Umem::lease` invokes current capability validity and exclusively retains one
frame through DMA. Revocation rejects new leases; it never frees an existing
lease. Drivers release leases only after terminal DD or a proven quiescence.
Direct queue claims exclude competing software claims on that interface.
Both the native `AF_BYPASS` capability/ring contract and the Linux `AF_XDP`
user-UMEM + shared `mmap` ring layout (`XDP_PGOFF_*`, `XDP_MMAP_OFFSETS`,
`XDP_STATISTICS`) are supported. The RX ring page is writable by
the program, so `recv` uses an entry of it only if it names a whole frame of the
UMEM and at most one frame of bytes, and counts and skips any other. They exist
alongside `NETLINK_ROUTE` `tc` (`taprio`,
`cbs`, `etf`, offloaded `mqprio`) and `NETLINK_GENERIC` `ethtool` MAC Merge (`ETHTOOL_MSG_MM_*`).


### 3.1 Interface object

```rust
pub struct IfaceId(u32);
pub struct IfaceInfo {
    pub id:          IfaceId,
    pub mac:         [u8; 6],
    pub mtu:         u16,
    pub features:    IfaceFeatures,       // Checksum, TSO, GRO, RxHash, Vlan, …
    pub link_state:  LinkState,
    pub max_queues:  u16,
}

pub fn list(cap: &Cap<IfaceRegistry, Read>) -> impl Iterator<Item = IfaceInfo>;
pub fn open(id: IfaceId, rights: IfaceRights, cap: &Cap<IfaceRegistry, Bind>)
    -> Cap<NetIface, _>;
```

The capability-gated interface registry is the canonical hardware inventory
for the control plane. Compatibility views include every driver-backed netdev,
even when an interface has not also joined the legacy kernel IPv4 data path.
Control-only objects are a separate, explicitly hidden registration class.

The legacy in-kernel IPv4 path also supports unload-safe, context-bearing send
dispatch for separately compiled drivers:

```rust
pub type SendFn = fn(&[u8], TxMeta) -> Result<(), ()>;
pub type SendCtxFn = fn(u64, &[u8], TxMeta) -> Result<(), ()>;

pub fn register(name: &str, mac: [u8; 6], send: SendFn) -> String;
pub fn register_with_driver(
    name: &str,
    mac: [u8; 6],
    send: SendFn,
    driver: &'static str,
    driver_version: Option<&'static str>,
    bus_info: String,
) -> String;
pub fn register_with_context(
    name: &str,
    mac: [u8; 6],
    cookie: u64,
    send: SendCtxFn,
) -> String;
pub fn try_register(name: &str, mac: [u8; 6], send: SendFn, ifindex: u32)
    -> Result<String, i32>;
pub fn try_register_with_context(
    net_ns_id: u64,
    name: &str,
    mac: [u8; 6],
    cookie: u64,
    send: SendCtxFn,
    ifindex: u32,
) -> Result<String, i32>;
pub fn register_requested(name: &str, mac: [u8; 6], cookie: u64, send: SendCtxFn)
    -> Result<String, i32>;
pub fn keep_name(want: &str) -> Result<KeptName, i32>;
impl KeptName { pub fn as_str(&self) -> &str; pub fn registered(self); }
pub fn dev_valid_name(name: &str) -> bool;
pub fn ifname_attr(raw: &[u8]) -> Result<&str, i32>;
pub fn reserve_ethernet_name(mac: [u8; 6]) -> &'static str;
pub fn unregister(name: &str) -> bool;
pub fn retire_for_rebind(name: &str) -> bool;
pub fn rebind_name(name: &str) -> Option<&'static str>;
pub enum NetSysfsEvent<'a> { Added(&'a str), Updated(&'a str), Removed(&'a str) }
pub type NetSysfsFn = fn(NetSysfsEvent<'_>);
pub fn install_net_sysfs_hook(hook: NetSysfsFn);
```

For a port registered or reserved with the Ethernet `eth%d` pattern, the boot
argument `ifname=ethN:aa:bb:cc:dd:ee:ff` assigns that name to its probe-time
unicast MAC. The kernel reserves each mapped name during dynamic name allocation
even if a different port probes first. Names use canonical decimal indices.
The first valid mapping for a name or MAC wins. A duplicate hardware MAC
falls back to an available unpinned name if the mapped name is occupied.
Explicit driver names and rebind reservations keep their existing semantics.

The `try_` forms are `register_netdevice` with its result: a non-zero
`ifindex` is the index the device must get (`dev_index_reserve`: -EBUSY when a
device of its namespace holds it, -EINVAL above `INT_MAX`), and a
NETDEV_REGISTER notifier's errno
unregisters the new device again (`unregister_netdevice_queue`, so listeners
see NETDEV_UNREGISTER) and is returned. The name must be one that a device may
have (`dev_valid_name`: 1 to 15 bytes, not `.` or `..`, no `/`, `:` or white
space; at most one `%`, of a `%d`; not `all` or `default`: -EINVAL) and that no
device, in any namespace, has and no driver keeps (-EEXIST); a template whose
next name has more than 15 bytes is -ENFILE. User space makes devices through
these forms only. The infallible forms are for drivers: they return the name
either way, and one that registers a name again takes over its earlier entry;
where user space has a device of that name it gets another name (`eth%d`), which
it is told. Allocated ifindexes skip those in use in the namespace.

`register_requested` is for a driver that makes a device for user space
(`NL80211_CMD_NEW_INTERFACE`), with the rules of the `try_` forms. The caller
keeps the name with `keep_name` before the driver prepares the device: until
`KeptName` is dropped, or its `registered` says that the device has the name,
nothing else gets it.

`ifname_attr` reads an `IFLA_IFNAME` as `ifla_policy` and `nla_strscpy` do: an
empty one or one of more than 15 bytes is -ERANGE, and the name ends at the first
NUL. `try_register_with_context` makes the device in the network namespace
`net_ns_id`: no other one, the initial one included, sees it, hears of it by
`NETDEV_REGISTER` or gets an event. Sysfs has the devices of every namespace, each
in the view of its own (`snapshot_for_sysfs`, `snapshot_by_sysfs_key`). It calls them
by `sysfs_key`, the key but for the `lo` of a namespace.

```rust
/// Unique over all namespaces, never reused while the device exists.
pub struct DevUid(/* u32 */);
impl DevUid {
    pub const NONE: Self;
    pub const fn raw(self) -> u32;
    pub const fn from_raw(raw: u32) -> Self;
    pub const fn port(self) -> u32;
}
pub fn lookup_uid(uid: DevUid) -> Option<NetIfaceSnapshot>;
pub fn uid_of(key: &str) -> Option<DevUid>;
pub fn by_index_in(net_ns_id: u64, ifindex: u32) -> Option<NetIfaceSnapshot>;
pub fn lookup_port(port: u32) -> Option<NetIfaceSnapshot>;
pub fn port_of(key: &str) -> Option<u32>;
pub fn redirect_port(key: &str, ifindex: u32) -> u32;
```

An ifindex is a number that programs see and give. It means nothing without its
network namespace, and a move may change it. What the kernel keeps for a device, or
about one, has the device's `DevUid` (`NetIfaceSnapshot::uid`), which is its
`struct net_device *`: it stays the same for as long as the device exists, and no
program sees it.

`register_with_context` stores only an opaque cookie and a permanent in-tree
trampoline. It never stores module text directly. A snapshot may outlive
`unregister`; invoking such a snapshot must fail closed when its cookie no
longer resolves to a live owner/device context. Dispatch copies the hook out
under the registry lock and invokes it after releasing the lock, matching the
re-entry rules of `register`.

Removing an interface also discards its IPv4 address, mask, gateway and DNS
binding, along with its UDP socket state and pending ARP work. Its IPv4 and
IPv6 addresses, the routes out of it, its IPv6 neighbours, routers and packets
waiting for one, and its bridge port (`br_device_event`) go too. Re-registering
the same name starts without any of these; another interface's configuration is
unaffected.

`retire_for_rebind(name)` handles a driver recovery that Linux performs
without unregistering the `net_device` (mac80211 `ieee80211_restart_hw`). It
removes the interface and drops its send hook and cookie, like `unregister`,
and at the same moment it reserves the exact name and keeps the entry. No
`%d` allocation can take the name in the meantime. A new driver generation
calls `rebind_name(name)`, which returns the name while it is retired and
unregistered and `None` otherwise. The new generation then registers it. That
registration restores the retired entry's ifindex, admin state, addresses,
MTU, namespace and counters, as an in-place same-name re-registration does,
so the interface keeps its `wlan%d` name and ifindex across generations. When
its namespace ends in the meantime, the entry goes to the initial one, closed and
without addresses, as registered devices do.

### 3.1a Monitor link representation

`iface::LinkLayer` defaults to `Ethernet`; `Ieee80211Radiotap` is a separate
monitor representation (`ARPHRD_IEEE80211_RADIOTAP = 803` in rtnetlink
and packet socket metadata). `set_link_layer(name, kind)` requires the caller
to hold live interface-control authority and accepts a change only while the
interface is administratively down with no carrier. It invalidates existing
bound packet hooks. Primary/FIB egress selection excludes monitor devices.
Ordinary Ethernet registrations and link transitions retain their existing
behavior.

Monitor transmit is radiotap injection only (mac80211
`ieee80211_monitor_start_xmit`). Every snapshot transmit entry point
(`xmit*`, `xmit_frame*`, `xmit_direct*`, packet sockets) on a radiotap
device goes to `iface::monitor` instead of the Ethernet driver hook: the
frame needs a version-0 radiotap header whose length fits the frame
(`ieee80211_validate_radiotap_len`), the outgoing packet taps
(`dev_queue_xmit_nit`, network offset 0, skipped for `PACKET_QDISC_BYPASS`)
see it, then the hook a retained driver bound with
`enable_monitor_tx(token, cookie, send: MonitorTxFn)` receives the whole
radiotap+MPDU buffer. The hook belongs to that token's capture generation:
it is accepted only while the generation is current with carrier, and any
retirement (DOWN, mode, MAC, namespace, rebind, `end_monitor_rx`) leaves a
later generation without one. Without a current hook, and for a frame with
transmit timing, the transmit fails (`NET_XMIT_DROP`). No lock is held
across the hook. The driver parses the radiotap fields and applies its own
emission and regulatory policy; the hook grants no RF authority.

A retained native driver calls `begin_monitor_rx(expected_snapshot)` only after its
sniffer/channel receipts. This returns an opaque `MonitorRxToken` containing
the original registration, ownership, MAC, ifindex, namespace and unique epoch,
conditional on current monitor type, administrative UP and the same pre-start
name/registration/ownership/MAC/ifindex/namespace/packet generation. Its carrier
publication is atomic with that identity check;
reused names cannot accept an old native setup or its carrier update. `monitor_rx_current(token)` also requires carrier.
`on_monitor_frame_from(token, radiotap_and_mpdu)` verifies that current owner
and bounded version-0 radiotap extent, then delivers only to AF_PACKET. It
never invokes Ethernet/IP/XDP ingress or station frame-ring publication.
The native adapter must validate the original frame and metadata before this
boundary. `end_monitor_rx(token)` retires only that current generation and withdraws
its carrier. Monitor DOWN, MAC ownership changes and namespace/rebind transitions also withdraw
carrier before another native owner can start.

Mode changes, monitor DOWN, MAC changes, native capture stop, unregister, driver rebind
and namespace changes fence capture publication. Bound AF_PACKET hooks must
be explicitly rebound after ownership/representation retirement; UP alone
cannot resurrect an old monitor or station binding. A binding records the
device's packet generation and checks it again at receive, including a bind
or hook snapshot racing retirement. An unbound namespace-wide raw socket
retains its explicitly granted namespace-wide capture scope. Packet socket
creation continues to require the existing raw-socket authority; a monitor
RX token grants no userspace permission. Driver control and administrative
open/stop callbacks never execute under the capture publication lock.

### 3.2 Frame rings

`narf_net_queue::QueueReadiness<K>::can_dequeue(&self, key: K) -> bool` is a
nonblocking readiness query shared by drivers and schedulers. The caller
chooses the key type and the implementation maps it to its device or transport
state. The driver reserves credit at submission and owns completion. The
trait is available to loadable drivers without pulling in the kernel stack.

```rust
pub struct Frame {
    pub data:     Cap<DmaBuffer<u8>, _>,  // zero-copy; payload stays in DMA buffer
    pub len:      u16,
    pub offloads: FrameOffloadFlags,       // CsumOk, GsoSize, RxHash, RxTimestamp
    pub queue:    u16,                     // which RX/TX queue this came from / goes to
}

pub fn rx_ring(iface: &Cap<NetIface, Rx>, queue: u16) -> Ring<Frame>;
pub fn tx_ring(iface: &Cap<NetIface, Tx>, queue: u16) -> Ring<Frame>;
```

- Zero-copy: frame data is a `DmaBuffer` cap; neither `net/` nor the
  stack daemon ever touches the bytes on the hot path.
- Multi-queue is explicit. The consumer chooses queue affinity;
  default is "per-CPU queue" for hash-steered RX.
- A zero-copy TX allocator chooses its queue before handing out a `Frame` and
  records that choice in the frame. The driver submits and recycles the buffer
  on the same queue; it must not return it to an interface-wide pool shared by
  independent completion cores. A TCP connection bound to a transmit queue
  (`Tcb::tx_bind`) acquires only from that queue's pool
  (`NetIfaceSnapshot::tx_acquire_on_queue`); an empty bound pool falls back to
  the copy path, never to another queue's pool, so each pool covers exactly
  the frames its own ring holds in flight. Before the binding exists (the
  handshake and the first data segment) the pool is the queue the frame is
  posted on: on an egress with a transmit-queue contract that of the
  connection's transmit hash (`xps::netdev_pick_tx`), or without a hash
  `TxBackpressure::tx_select_queue` of the flow, placed through
  `rss::flow_probe_ipv4` / `rss::flow_probe_ipv6` (the shortest frame whose
  `flow_tuple` is the flow), so the binding then made from the first frame
  names the same queue (`NetIfaceSnapshot::tx_acquire_ipv4_flow` /
  `tx_acquire_ipv6_flow`). Only an egress without the contract uses the flow
  hash (`ipv4_flow_queue`, the one its driver posts by) or round-robin. A
  frame built in one queue's pool and posted on another moves a buffer between
  pools at every completion, draining the first. A pool frame that is not
  transmitted — dropped by netfilter, copied onto an unresolved neighbour's
  queue (`NetIfaceSnapshot::tx_return`), or rejected or refused by the driver —
  returns its buffer to the pool it came from; it is never freed.
- Resolved interface snapshots retain references to their TX recyclers. The
  routing/TCP fast path acquires from that snapshot, not by taking the global
  interface-registry lock once per packet.
- Per-queue RX publication (`Interface::rx_queue_ring(q) -> Option<&Lock<
  Option<Consumer<Frame, RX_RING_N>>>>`, Linux: one NAPI context per vector,
  `skb_record_rx_queue`): a consumer that takes queue `q`'s ring receives
  that queue's frames only (`Frame::queue == q`), and they stop going to
  `rx_ring()`; queues whose ring nobody took keep publishing on `rx_ring()`
  with `Frame::queue` naming the queue, so existing `rx_ring()` consumers
  are unchanged. The default is `None` (every queue on `rx_ring()`).

`Frame::take_tx_charge() -> Option<txq::TxCharge>` transfers an attached TCP
byte charge to a copy-mode driver's completion record. The driver may then
release the frame storage while retaining the charge until DMA completion
or a terminal reset; `None` means the frame has no charge.

The in-tree `Frame` owns a DMA buffer, payload offset and length. Its
`tx_meta()` / `set_tx_meta(TxMeta)` and `rx_meta()` / `set_rx_meta(RxMeta)`
accessors carry offload metadata with the same IPC ownership transfer.
Constructors default to plain TX and unchecked RX. `payload_mut()` invalidates
RX checksum results; decomposition into DMA parts discards metadata.

`Interface::offloads() -> OffloadCapabilities` reports the implemented frame-ring
profile: TCP/UDP TX checksum (`tx_checksum`, and `tx_udp_checksum` if the stack is
to leave that of its UDP datagrams to the device too), RX checksum reporting, the
longest frame that the device cuts itself (zero means unsupported) of TCP over
IPv4 (`max_tso_bytes`), TCP over IPv6 (`max_tso6_bytes`) and UDP
(`max_uso_bytes`), the same inside a UDP tunnel (`tunnel_gso`, `tunnel_gso_csum`),
and VLAN insertion. The default advertises none.
`TxMeta::xfrm` (`Option<xfrm::device::XfrmTxOffload>`, Linux `xfrm_offload`)
is an IPsec offload request; the stack sets it only towards a device with
`XfrmDevOps` and checks it on transmit (§3.6c), and the copy-mode transmit
paths refuse a frame that carries one.
Producers must negotiate before setting `TxMeta`. Packets contain ordinary wire
headers; drivers prepare hardware checksum seeds, validate lengths and reject
unsupported requests rather than transmit partially checksummed packets.
`TxMeta::tso_mss` with `csum_l4` of UDP is `SKB_GSO_UDP_L4`, `TxMeta::tunnel` is
where the headers of a packet inside a UDP tunnel are (`SKB_GSO_UDP_TUNNEL`), and
`TxMeta::csum_valid` says of a forwarded frame that its checksum was found right.
TCP sends long frames by `max_tso_bytes` over IPv4 and by `max_tso6_bytes` over
IPv6. A `UDP_SEGMENT` datagram that fits `max_uso_bytes` goes to the device whole,
and any datagram without its checksum by `tx_udp_checksum`, unless IPsec is in use,
it leaves in fragments, or it is a short one behind IPv6 extension headers. Both may
have IP options or extension headers before them. A bridge, a router, a VLAN, bonding, macvlan or VXLAN
device that hands a frame to a device that cannot do what it asks for has it done
before (`vlan::sw_fallback`, `validate_xmit_skb`). ethtool shows and switches
these as `tx-tcp-segmentation`, `tx-tcp6-segmentation` (one switch unless
`tso6_apart`), `tx-udp-segmentation`, `tx-udp_tnl-segmentation` and
`tx-udp_tnl-csum-segmentation`.
`RxMeta::csum_l3` means a verified IPv4 header checksum; IPv6 never sets it.
`csum_l4` means verified TCP/UDP. Consumers verify in software whenever a flag
is false. `RxMeta::vlan_tag` carries the stripped 802.1Q tag (TCI: PCP + CFI +
VID, same meaning as `TxMeta::vlan_tag`) when hardware stripped the tag and
reported it in the RX descriptor; `None` means no stripped tag was reported.
`RxMeta::rx_hash_type` is the `skb_set_hash` type of `rx_hash`
(`RxHashType::{None, L2, L3, L4}` = `PKT_HASH_TYPE_*`; only `L4` is
`skb->l4_hash`). `RxMeta::csum_level` is a driver's own
`CHECKSUM_UNNECESSARY` level (`__skb_incr_checksum_unnecessary`,
`RxMeta::incr_checksum_unnecessary`); `None` leaves the verdict to
`csum_l4`. `RxMeta::csum_unnecessary()` is `skb_csum_unnecessary`.
These fields describe the in-kernel frame-ring contract; they do not
change the stack-daemon attach wire ABI.

The stack's metadata receive entry carries these fields to the protocol
handlers (Linux: the skb a driver hands `napi_gro_receive`):

```rust
pub fn iface::on_rx_frame_meta(name: &str, frame: &mut [u8], meta: &RxMeta, queue: Option<u16>);
pub fn iface::on_native_rx_meta(name: &str, frame: &mut [u8], meta: &RxMeta, queue: Option<u16>);
pub fn iface::RxBatch::receive_meta(&mut self, frame: &mut [u8], meta: &RxMeta, queue: Option<u16>);
pub fn iface::install_rx_meta_handler(h: RxMetaHandler); // tcp_stack::init
pub fn vlan_reinsert(bytes: &[u8], tci: u16) -> Vec<u8>;
```

`frame` is the wire bytes without a tag the hardware stripped; `queue` is
the recorded RX queue (`skb_record_rx_queue`; `None` = not recorded).
`on_rx_frame_meta` runs the interface's XDP program in the stack (a driver
without native XDP); `on_native_rx_meta` / `receive_meta` follow a native
XDP PASS. An unpublished (empty) name delivers nothing. With no metadata
handler installed the frame goes to the bytes-only entry with the tag
re-inserted (`vlan_reinsert`), so `install_rx_handler` fixtures keep seeing
wire bytes; the bytes-only entries are unchanged. The stack honours the
metadata as Linux does: the bypass claims see `queue` (a socket bound to
another queue of the interface does not take the frame, `xsk_rcv_check`;
`classifier::classify_on` / `classify_after_xdp_on`, which also take the
device's network namespace: `XdpSocket::bind_in(net_ns_id, name, queue)` finds
the device there, and the socket's flow claim matches, and its software transmit
(`iface::send_on_in`) uses, a device in that namespace only); AF_PACKET hooks
(`raw_sock::netif_receive_meta`) see the hardware tag as `skb->vlan_tci`
without re-parsing the frame, `SKF_AD_QUEUE` reads `queue + 1`
(`skb->queue_mapping`), `SKF_AD_RXHASH` reads `rx_hash`, and
`PACKET_AUXDATA` reports `TP_STATUS_CSUM_VALID` under
`CHECKSUM_UNNECESSARY`; tags go through the receive core (`rx_core`,
below) like in-frame ones; `CHECKSUM_UNNECESSARY` skips the TCP, UDP
and ICMP checksums over IPv4 and IPv6 (`ipv6_stack::rx_frame_csum`,
`icmp_sock::on_icmp_rx_csum`; the IPv4 header checksum is always verified,
`ip_rcv_core`); software GRO keys tagged frames by their tags and takes
the driver's `CHECKSUM_UNNECESSARY` (below).

Software GRO is an explicit per-interface receive property:

```rust
pub fn iface::set_software_gro(name: &str, enabled: bool) -> bool;
```

New interfaces default to disabled. A driver opts in only when every RX path
feeding that interface flushes the current CPU's GRO table at poll completion.
Enabling one interface never changes receive semantics for another interface;
`NetIfaceSnapshot::software_gro` records the selected state.

A driver may hand its frames over, and flush GRO, from its own protection
domain. The stack allocates shared memory for as long as it has the frame
(`tcp_stack::rx_handler*`, `gro_flush`), because what it keeps belongs to a socket
that any task may read. `net_tx_action`, the CAN timer and a transmit watchdog's
reset do the same.

`gro::napi_gro_receive(dev, name, net_ns_id, frame, meta, queue)` is where
every received frame whose XDP verdict was PASS enters the stack
(`napi_gro_receive` → `dev_gro_receive`), before RPS and the receive core:
the AF_PACKET taps see merged frames, as on Linux. GRO is skipped
(`netif_elide_gro`) without `software_gro`, with a generic XDP program on
the device (`xdp_dev::generic_prog`), on loopback and for an unnamed legacy
ingress. Held flows sit in `GRO_HASH_BUCKETS` (8) buckets by `hash & 7`, at
most `MAX_GRO_SKBS` (8) each (the bucket's oldest is evicted,
`gro_flush_oldest`); `gro::gro_flush()` (also `tcp_stack::gro_flush()`)
drains this CPU's node bucket by bucket, oldest first (`__gro_flush`).
Released frames go to `rx_core::netif_receive_skb` with the first segment's
`RxMeta`, `CHECKSUM_UNNECESSARY` (`skb_gro_incr_csum_unnecessary`) and
`gro_segs`; a frame GRO validated but did not hold is delivered
`CHECKSUM_UNNECESSARY` too.

The coalescer follows Linux's merge rules (`inet_gro_receive`,
`ipv6_gro_receive`, `vlan_gro_receive`, `tcp4_gro_receive`,
`tcp6_gro_receive`, `tcp_gro_receive`). `gro::Gro::offer_skb(&GroSkb, frame,
flushed)` takes the flow identity `gro_list_prepare` compares besides the
headers: the delivering interface and namespace, the tags the frame arrived
with (`rx_core::TagTrail`: the hardware `vlan_all` and the in-frame headers
`vlan_gro_receive` compares, whole TCIs), `skb_get_hash_raw`, and the MAC
header up to `net_off` (`compare_ether_header`; a VLAN device without
`REORDER_HDR` delivers an 18-byte MAC header). `GroSkb::csum_unnecessary` is
the driver's `CHECKSUM_UNNECESSARY` (`csum_cnt` non-zero): the TCP checksum
is then not summed (`skb_gro_checksum_validate` is skipped), the IPv4
header still is. Released frames (`gro::Released`) carry their own
interface, namespace and network offset. Eligible are an unfragmented IPv4
segment without IP options whose total length matches the frame (no
Ethernet padding) and whose IPv4 and TCP checksums verify, and an IPv6
segment whose payload length matches the frame, behind at most 12
hop-by-hop / routing / destination-options headers
(`ipv6_gro_pull_exthdrs`), whose TCP checksum verifies; anything else is
delivered unchanged, after any segments held for its flow. IPv6 flows are
told apart by version and flow label, next header and the extension-header
bytes (`ipv6_gro_receive`'s `same_flow`). A segment joins a held flow only
when it continues the sequence, is no larger than the flow's first segment
(its MSS), keeps the merged packet under `GRO_LEGACY_MAX_SIZE` (65536) from
its network header (`skb_gro_receive`), and matches the held header in
every other field: TCP flags except PSH, ACK, window, all option bytes
(timestamps included), and for IPv4 TTL, TOS, DF and a fixed or
per-segment-incrementing IP ID (`inet_gro_flush`), for IPv6 the traffic
class and hop limit (`ipv6_gro_flush`). PSH or a short segment ends the
batch. SYN/FIN/RST/URG, pure ACKs and segments without ACK are never held;
they flush their flow first. A merged segment carries a full TCP checksum
(LINUX-GAP: `tcp_gro_complete` leaves `CHECKSUM_PARTIAL`'s pseudo-header
sum); its auxdata status is `TP_STATUS_CSUMNOTREADY` as for Linux's
`CHECKSUM_PARTIAL` skb.

### 3.2a Software checksum primitives

```rust
pub fn ip_checksum(buf: &[u8]) -> u16;
pub fn ones_complement_sum(buf: &[u8]) -> u16;
pub const fn ones_complement_add(a: u16, b: u16) -> u16;
```

`ones_complement_sum` returns the folded, uncomplemented RFC 1071 sum.
`ones_complement_add` combines independently folded sums; every fragment but
the last must have even length so the wire's 16-bit word alignment is
preserved. The L4 pseudo-header helpers use these primitives without allocating
or copying the segment body.

### 3.3 Control-plane operations

```rust
pub struct AdminHandle { /* revocable AdminCap + bound interface identity */ }
pub fn set_link(admin: &AdminHandle, up: bool) -> Result<(), AdminError>;
pub fn set_mtu (admin: &AdminHandle, mtu: u32) -> Result<(), AdminError>;
pub fn set_mac (admin: &AdminHandle, mac: [u8; 6]) -> Result<(), AdminError>;
pub fn add_ipv4(admin: &AdminHandle, addr: [u8; 4], prefix: u8) -> Result<(), AdminError>;
pub fn set_primary_ipv4(admin: &AdminHandle, addr: [u8; 4], prefix: u8) -> Result<(), AdminError>;
pub fn del_ipv4(admin: &AdminHandle, addr: [u8; 4], prefix: u8) -> Result<(), AdminError>;
pub fn add_ipv6(admin: &AdminHandle, addr: [u8; 16], prefix: u8, config: Ifa6Config) -> Result<(), AdminError>;
pub fn del_ipv6(admin: &AdminHandle, addr: [u8; 16], prefix: u8) -> Result<(), AdminError>;
pub fn add_ipv4_route(admin: &AdminHandle, route: AdminIpv4Route, nlflags: u16, any_iface: bool) -> Result<Option<RouteEvent>, AdminError>;
pub fn del_ipv4_route(admin: &AdminHandle, key: AdminIpv4RouteKey) -> Result<Option<RouteEvent>, AdminError>;
pub fn add_ipv6_route(admin: &AdminHandle, route: AdminIpv6Route, nlflags: u16, any_iface: bool) -> Result<RouteEvent, AdminError>;
pub fn del_ipv6_route(admin: &AdminHandle, key: AdminIpv6RouteKey, any_iface: bool) -> Result<Option<RouteEvent>, AdminError>;
pub fn set_neighbor(admin: &AdminHandle, neighbor: Neighbor) -> Result<(), AdminError>;
pub fn del_neighbor(admin: &AdminHandle, key: NeighborKey) -> Result<(), AdminError>;
pub fn stats   (iface: &Cap<NetIface, Read>) -> IfaceStats;
```

Admin is deliberately separate from Rx/Tx: a stack daemon needs Rx+Tx but
usually not Admin. `AdminHandle` binds the revocable authority to exactly one
interface; every operation checks current cap validity before mutation.

`set_primary_ipv4` replaces the first address and its prefix under RTNL
(`devinet_ioctl`): the old one is deleted as any other (its secondary
addresses go with it, see below), and the new one keeps its prefix-route
policy. It updates the connected routes for the affected prefixes, leaves the
gateway unchanged and tells the listeners of RTNLGRP_IPV4_IFADDR. A non-initial namespace stores its own loopback primary
through `LoopbackChange::SetPrimaryIpv4`.

The legacy Linux-compatibility registry retains the `register_netdevice`
metadata that sysfs and rtnetlink expose: name/address assignment types,
queue length, group/link mode, protocol/dormant/testing state, alias, physical
carrier, driver-reported speed/duplex, carrier transition counts, and the
complete `rtnl_link_stats64` counter set. `set_link_state` changes only
administrative `IFF_UP`; a driver publishes an authoritative PHY sample with
`set_link_metadata(name, carrier, speed_mbps, duplex)`. A driver whose
hardware reports transceiver/module state publishes it separately with
`set_link_media(name, media_available, phy_type, phy_type_name)` (issue #791 / #867):
`media_available` is `Some(true)` while a module is seated even when the
link is down and `Some(false)` for an empty cage, and it is deliberately
NOT cleared on carrier-down; `phy_type` is the family's raw firmware
PHY-type code (`I40E_PHY_TYPE_*` for i40e), and an empty cage clears it, so no type is ever
reported for a module that is no longer seated. The fourth argument,
`phy_type_name`, is the decoded name for that code (issue #867) — for
i40e the `I40E_PHY_TYPE_*` suffix (`"SFI"`, `"10GBASE_SR"`) from the
sourced Linux table; other families publish their own table's names as
they gain decodes, `None` until then. It follows the raw code exactly:
it survives carrier-down and clears with an empty cage. `publish_link` in the
shared driver publication layer forwards a sample's media fields
through `set_link_media` when present. Rtnetlink/sysfs surfacing of
the media fields is still open (see #867): the fields exist in entry
and snapshot metadata so a consumer can read them, but no
sysfs/rtnetlink file renders them yet — that surfacing decision is the
documented remainder, not a silent drop.
hardware must be started on `IFF_UP` (`ndo_open` / `ndo_stop`) installs
`iface::set_open_stop(name, hook: fn(&str, bool)) -> bool` after `register`
(registration clears it); `set_link_state` calls the hook on every real
transition, with the registry lock released and before NETDEV_UP / NETDEV_DOWN.
The hook runs in the caller's context and must not block, so an asynchronous
open completes in the driver's own task, which brings the interface back down
with `set_link_state(name, false)` if it fails (Linux `dev_open` fails
synchronously and never sets `IFF_UP`). A driver whose open can finish
synchronously installs `iface::set_ndo_open_stop(name, hook: fn(&str, bool)
-> Result<(), i32>)` instead (or implements `OpenStopTarget::open`): an open
(`try_set_link_state(name, true)` -> `Result<(), i32>`, `AdminHandle::set_link`)
of a down device first raises NETDEV_PRE_UP (a notifier errno vetoes), then
runs the hook's open before `IFF_UP` is committed; its errno is returned and
the device stays down; its stop runs after NETDEV_GOING_DOWN.
`AdminHandle::set_link(true)` checks the handle's authority, then
`netif_device_present` (`NicControl::device_present`, -ENODEV), before any
of that. VLAN and MACsec devices use this hook. Common ingress and
egress paths update packet/byte/multicast/drop counters once, and procfs,
sysfs, and rtnetlink consume the same snapshots rather than constructing
compatibility-only values.

Wired drivers may install `iface::set_device_control(name,
TcbArc<dyn DeviceControl>)` after registration. `DeviceControl::configure`
receives the proposed `DeviceConfig` (MTU, MAC, promiscuity, all-multicast and
hardware-address lists) with the registry lock released. The multicast list has
every IPv4 and IPv6 group that the device is in, so a driver takes no other
multicast than what is on it. Control transactions
are serialized per interface without masking IRQs across the driver callback;
reentrant/concurrent changes return EBUSY, but a receive mode of a device that
is configured under rtnl (`configures_under_rtnl`) goes into the registry and
the device is told later (`rx_mode::defer`). A device whose control has no
`unicast_filter` is asked to be promiscuous while it has another unicast
address (`IFF_UNICAST_FLT`, `uc_promisc`). Metadata commits only after the
driver accepts; a receive-mode change is then applied to what the registry has
by that time, and a new address gives a new ownership epoch. Re-registration clears the old hook. Drivers without a hook
retain registry-only behavior. `try_set_mtu`/`try_set_mac` preserve driver
errnos; bool wrappers remain available. `AdminError::DeviceError(errno)` carries
hardware failures through administrative handles to rtnetlink and ioctl
callers, rather than treating a hardware rejection as a missing interface.
`set_open_stop_target(snapshot, Arc<dyn OpenStopTarget>)` adds a registration-owned
callback receiver. Installation compares the original immutable registration;
re-registration clears both hook forms. `OpenStopEvent` carries the original
transition and exposes `name`, `up` and a current-registration/namespace/ownership
epoch observation. `original_snapshot()` clones that sealed original transition
without a registry lookup, currentness check or grant. A stale event still
returns its original metadata; the clone cannot follow a replacement and does
not authorize a native operation. A trusted target captures its original
concrete driver and uses that driver's actual current device capability; it must not resolve a new
receiver by name. UP additionally requires the original event generation;
retired DOWN may clean up only the captured old device. This event is no grant.
Callbacks run after Registry, IFACES and PUBLISH locks are released. Reentrant
retirement or reversal fences the later packet-socket UP/DOWN notification.
`OpenStopEvent::native_identity()` may capture a denial-only weak
`native_emission::Lifetime` outside native State/provider locks. It succeeds
only for the event's exact original current UP Ethernet registration,
namespace, ownership epoch, IFINDEX and MAC, and compares the returned
registration with that original event. DOWN, stale/rebound and non-Ethernet
events refuse. The token's fixed `current()` does no virtual query or registry
lookup: real metadata retirement synchronously closes it before a DOWN,
rebind, MAC/namespace/representation change callback can run; later UP or
same-name/index/MAC replacement never revives it. It keeps no provider alive
and supplies no administrative/device/RF/wake/cleanup permission. Actual
trusted driver binding and current original capabilities remain independent
requirements at every native operation. A retired DOWN can still clean up
only the captured original receiver through its own current device authority.

`OpenStopEvent::observe(expected_snapshot)` observes existing administrative
state for that exact sealed registration, ownership, name, namespace, IFINDEX,
MAC, link representation, packet generation and UP state. A mismatch refuses;
the method neither dispatches a callback nor follows a same-name replacement.
This lets a newly bound original receiver explicitly capture an actual UP
state preserved across a driver rebind, without fabricating DOWN/UP transitions.
The returned observation grants nothing. A driver may feed it to its captured
target only after installation and after releasing metadata/provider locks;
all original currentness and native device/RF requirements remain independent.
Existing hook installation keeps its transition-only callback behavior.

The legacy `fn(name, up)` hook retains its original-device binding precondition;
a check immediately before that function does not make a fresh name lookup safe
against concurrent replacement.

`set_link_metadata_for(snapshot, carrier, speed_mbps, duplex)` additionally
compares the original name, namespace, ifindex and nonzero ownership epoch
under the same IFACES publication lock. DOWN/UP, namespace-away/back and
same-name/index rebind cannot revive a stale physical-link observation or let
it clear a successor's carrier. This snapshot is no device/admin grant: the
trusted driver separately supplies actual native receipts/current authority.
No callback or capability invocation runs under this comparison/publication.
`withdraw_link_metadata_for(snapshot)` is a teardown-only complement: an
immutable, nonwrapping registration identity permits carrier withdrawal after
administrative DOWN or namespace changes, but rejects a replacement registration
even with the same name/index/MAC. It can only clear carrier/speed/duplex and
provides no packet, administrative or carrier-up authority.

`stack::control_registered(&StackAttach)` validates the registered interface
handle and daemon identity through `Cap::invoke`, returning an interface-bound
`StackAttachReply` without changing frame routing. This supports a wireless
control service alongside the existing IP stack. Its administrative handle
retains both source grants and becomes unusable when either is revoked;
creating it does not attach an XDP socket or consume interface frame rings.
Delegated administration remains bound to the original still-registered typed
`NetIface` handle and its legacy registration identity, including the explicit
absence of a legacy entry for a typed-only device. Each `authorize_interface`
and `check_live` boundary invokes the Admin, source daemon and exact source
interface grants and rechecks that binding. A live capability dropped from the
registry cannot freshly authorize a replacement with the same name; neither can
a same-name/index/MAC legacy rebind renew the old delegation. A fresh delegation
through the current registered handle captures its own registration. Device
namespace moves preserve registration while authorization still requires the
current namespace. Retired binding returns `NoIface`; revoked grants return
`AuthorityRevoked`. Kernel namespace/name administrative handles retain their
existing independent scope. Native async drivers still recheck current authority
and actual device/interface generations at every awaited/publication boundary.

`AdminHandle::set_link`, `set_mtu` and `set_mac` additionally perform their actual
metadata mutation inside the Admin/source-daemon/source-interface invocations.
The exact typed registry handle remains selected while IFACES compares the
original nonzero registration and changes that same entry. Retirement/rebind
after initial admission therefore cannot retarget these mutations. The outer
PUBLISH fence precedes Registry/IFACES acquisition; monitor invalidation and
detached driver/notifier effects occur after the typed Registry lock is released.
No driver callback runs under any registry/IRQ lock. Kernel namespace/name
handles retain their existing independent name scope. This mutation fence does
not yet change namespace transfer, address, route or neighbor table ownership;
those paths retain their existing operation boundaries and require separate
generation-aware side-effect work.

`Interface::control_namespace() -> Option<u64>` marks an actual control-only
object and its immutable namespace for that registration's lifetime. Such an
object has no frame-ring endpoints, link-up state, legacy IFACES entry or
fabricated ifindex. `Registry::register_control` performs registration inside
the actual `Cap<NetIface, Grant>::invoke`, validates the absent data boundary,
and returns a real typed interface handle. `ControlRegisterError` distinguishes
revoked authority, a data/noncontrol object and a duplicate name. Kernel
Ethernet snapshots/sysfs/rtnetlink omit it, and stack-daemon/XDP attachment
rejects it. Existing ordinary netdev registrations retain their behavior.

Delegated administration of a control-only object invokes the actual Admin,
daemon and still-registered typed interface grants, verifies absence of any
same-name legacy entry, and checks the object's actual namespace. A parent
interface's administrative handle grants no child administration. A fresh child
grant or existing authenticated namespace authority is required. The existing
namespace/name kernel handles can authorize that actual registered control
object in its namespace; discovery supplies no grant. Legacy netdev mutation
APIs have no IFACES entry to change. Trusted driver cleanup uses
`Registry::unregister_for_handle` to remove only its original typed registration;
an old live handle cannot remove a same-name successor or authorize hardware.

`Registry::register_control_child(grant, parent_cap, child)` additionally invokes
the actual physical parent's typed Write grant, requires its still-registered
ordinary interface/current namespace and records that exact cap relation.
`AdminHandle::control_registered_child(child_cap)` performs explicit delegation
inside the actual parent Admin, creating daemon, parent Write and fresh child
Write invocations. The child must still carry that registered physical-parent
relation in the same namespace; names, MACs and observed WDEV ids do not mint
authority. The returned fresh child Admin grants only that actual child and
retains the original parent Admin/daemon, both typed registrations and the
parent's original ownership epoch. Parent/daemon/child revocation, either
registration's replacement and parent namespace transfer invalidate it; an
away/back transfer needs a fresh explicit delegation. Registration, namespace
and ownership epoch compare inside one invoked Registry/IFACES observation.
Revoking the child's own Admin/Write grant does not revoke its parent.
Kernel namespace handles validate the actual current typed child/parent
relation and retain their existing scope, returning None rather than creating
another daemon grant. `is_control_child` observes only a current
explicit child delegation; it cannot promote an ordinary handle.

`AdminHandle::retire_control_child(child_cap, namespace)` withdraws only that
exact control registration, after its driver has completed native teardown.
The removal runs inside the current original Admin/daemon/parent/child
invocations and checks the recorded parent registration and ownership epoch.
Namespace kernel handles preserve their existing scope and invoke the actual
stored parent/child too. Cached immutable registry identity avoids driver
callbacks while its spinlock is held; removed interfaces are dropped outside
that lock. The returned `ControlRetirement::current()` is an observation-only
terminal-publication receipt: it rechecks the original grants and parent epoch
plus absence of the original child registration. It exports no capability,
administrative operation or successor lookup. Normal administration ends at
withdrawal; a same-name child requires a new explicit grant. Wireless callers
must additionally retain the exact retired WDEV/object/mode and original
socket through final ACK publication. Receipt validity alone proves neither
native retirement nor packet/RF authority.

### 3.4 Loopback

A built-in `Loopback` implementation of the contract. Always
available, backed by a kernel-internal Narf-Ring that loops TX →
RX. Used by `verification/` to test the contract without hardware.

Every network namespace has its own `lo` (Linux `loopback_net_init`). The
initial namespace's is the `iface::register_loopback_iface` registration.
`create_network_namespace_from(net_ns_id, creator)` is the `setup_net` hook the
namespace constructor calls, before the namespace is published, with the namespace
of the task that asks for it (`create_network_namespace` is the same for the initial
one). It gives the new namespace its TCP sysctls (§3.7a) and a `lo` at `iface::LOOPBACK_IFINDEX` (1) that is down, has
`IFF_LOOPBACK` only and no address, with a 64 KiB MTU.
`release_network_namespace` removes it. `iface::lookup_in(ns, "lo")` and
`iface::by_index_in(ns, 1)` resolve to it, and so do the device ioctls and
rtnetlink in that namespace. `iface::namespace_loopback(ns) ->
Option<NamespaceLoopback>` reports its `up` state, IPv4 addresses, MTU and
counters; it returns `None` for the initial namespace. A frame sent on it is
received on it, in that namespace only. Kernel IPv6 frames are dropped there
until the IPv6 receive path takes its device rather than a name.

`iface::change_namespace_loopback(ns, LoopbackChange) -> Result<bool, i32>` is
the only way to change a namespace's `lo`. `LoopbackChange` is one of `Link(up)`,
`AddIpv4(addr, prefix)`, `DelIpv4(addr, prefix)` or `Mtu(mtu)`. It returns
`ENODEV` when the namespace has no `lo` of its own, `ENOBUFS` when the memory
cgroup of the task has no room for an address, and `Ok(false)` when
nothing changed. It applies the Linux side effects: bringing `lo` up adds
127.0.0.1/8 unless that address is already there (`inetdev_event`
NETDEV_UP), and it holds `::1/128` while it is up. Taking it down keeps its
IPv4 addresses and drops its IPv6 ones (`addrconf_ifdown`), as for any device
(`ipv6::addrs::device_down`).
`RTM_NEWLINK`/`RTM_SETLINK`, `RTM_NEWADDR`/`RTM_DELADDR` and
SIOCSIFFLAGS/SIOCSIFMTU on that namespace's `lo` call it, and require
CAP_NET_ADMIN over the namespace. No delegated `AdminHandle` names it.
Setting its hardware address is `-EOPNOTSUPP`.
`netlink_route::iface_name_for_index_in(ns, ifindex)` and
`ifindex_for_name_in(ns, name)` resolve every rtnetlink device reference
(link, address, route, neighbour and qdisc requests) within the sender's
namespace (`__dev_get_by_index(net, ...)`). The kernel handle for the name
`lo` is the initial namespace's device. Route, neighbour and qdisc requests
on a namespace's own `lo` therefore answer `-EOPNOTSUPP` (a LINUX-GAP)
rather than changing the initial namespace.

### 3.5 Stack-daemon attach (Stage 4)

- A userspace daemon presents a `Cap<Stack, Install>` token (minted
  at boot by a maintainer's policy).
- On attach, the daemon binds one or more interfaces and claims its
  rings.
- The presented `Cap<NetIface, Write>` must exactly match the handle retained
  beside that interface in the canonical driver registry. A live cap minted
  for another or unregistered object is rejected before classifier state
  changes.
- Rings from hardware go **directly** into the daemon's Narf-Rings
  — the kernel does not interpose.
- Multiple stacks can coexist (one per interface, or one per
  cap-scoped domain); each has its own rings. The kernel does not
  multiplex among them.

### 3.6 Linux rtnetlink compatibility

**Netlink dumps** (`netlink_dump`, Linux `net/netlink/af_netlink.c`). A listing of
any family is made one datagram at a time, the next one when its reader has taken
the one before. A family gives a `Walk`: `start(reader)` before the first pass,
whose error is the `NLMSG_ERROR` to the request, and
`pass(&mut Skb, &mut Callback, reader)`, which puts messages into the datagram and
keeps the place of the last one, so that the next pass goes on behind it.
`EMSGSIZE` says that there is more; any other error, like the end, is the i32 of
`NLMSG_DONE`. `Dump::new(seq, walk)` is the callback of a socket, `start` begins,
`next_datagram(max_recvmsg_len, portid, ext_ack, reader)` makes the next one and
`ended` says that it was the last. A datagram has room for 3776 bytes
(`NLMSG_GOODSIZE`), or for what the reader's largest buffer had, up to 32448; a
message that is larger than that room doubles it until it fits, and one that does
not fit into 32448 bytes ends the dump with `EMSGSIZE`. `Callback::seq` is the generation of what is
listed: `Skb::put_checked` and `NLMSG_DONE` have `NLM_F_DUMP_INTR` when it moved
since the last message (`nl_dump_check_consistent`). `NLMSG_DONE` has a datagram of
its own where Linux gives it one (`Walk::done_apart`). `Reader` is the reading task:
a scheduling point between pieces, and the namespace names of its socket.
`Answer` is what a family answers a request with: `Messages` or a `Dump`, whose
`into_messages(ext_ack, reader)` makes all of it for a caller that is no socket.
A walk copies a few entries at a time with the table's lock held and makes the
messages without it. It finds its place again in a trie by prefix, in a sorted map
by key, among devices by ifindex, and in another list by the entry's number or, if
the list changed, by the entry. An entry that is there all along is listed once,
whatever comes or goes in between, but for the lists by number (IPv6 addresses and
neighbours, UDP sockets, rules of one priority, routes of one prefix): when the
entry where the walk stopped goes away together with one before it, the next one
may be left out, as with the numbers that Linux counts. LINUX-GAP: the devices of
all namespaces are in one list, which each piece of a dump goes over.

`NETLINK_ROUTE` (`netlink_route::dump_of(net_ns_id, request, options) ->
Option<Box<Dump>>`) provides Linux wire-compatible dumps for
`RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_GETNEIGH`, and
`RTM_GETRULE`, plus `RTM_GETQDISC`. Replies expose the interface registry,
configured IPv4 and IPv6 addresses, both IP-version FIBs, live IPv4 ARP plus IPv6 NDP neighbor
caches, the canonical local/main/default IPv4 policy rules, and each
interface's direct-ring `noqueue` discipline respectively,
echo the request sequence, identify the kernel sender with port ID zero, carry
`NLM_F_MULTI`, and terminate with `NLMSG_DONE`. Unsupported request types return
`NLMSG_ERROR(-EOPNOTSUPP)`. A dump of qdiscs is of the device `tcm_ifindex` and
the handle `tcm_handle` where they are not 0. A dump of classes (`RTM_GETTCLASS`)
is always of the device `tcm_ifindex`, and with a `tcm_parent` of the qdisc with
its major number. An IPv6 address's scope and flags have one
source, `ipv6::addrs`: `ipv6_addr_scope(addr)` is Linux's IPV6_ADDR_* scope
bits (0x10 `::1`, 0x20 fe80::/10, 0x40 fec0::/10, 0 otherwise, ULAs
included), `rt_scope()` maps them to the `RT_SCOPE_*` value RTM_NEWADDR
carries in `ifa_scope` (254 / 253 / 200 / 0, `inet6_fill_ifaddr`), and
`ifa_flags()` is the IFA_F_* word (PERMANENT only for an address with no
lifetime). `/proc/net/if_inet6` (`addrs::snapshot_in`) prints the device's
ifindex, `ipv6_addr_scope` and `(u8)ifa_flags`, starting with `::1` on lo
(`addrs::loopback_ifaddr`). Rtnetlink mutation requests follow
`rtnetlink_rcv_msg`: a non-GET request needs
`netlink_net_capable(skb, CAP_NET_ADMIN)` — CAP_NET_ADMIN over the socket's
network namespace (its owning user namespace), held both by the socket's
opener (recorded at `socket()`, the `file_ns_capable` half) and by the sending
task — or the reply is `NLMSG_ERROR(-EPERM)`. A capable sender may change any
device of that namespace (another namespace's device is `-ENODEV`) through
kernel-held interface handles minted once per interface
(`stack::kernel_admin`). A route socket may also be delegated an
interface-bound `AdminHandle`, which authorizes exactly that interface.
`RTM_NEWLINK`/`RTM_SETLINK` and IPv4 or IPv6
`RTM_NEWADDR`/`RTM_DELADDR` plus `RTM_NEWROUTE`/`RTM_DELROUTE` invoke the
typed operations in §3.3. An IPv4 `RTM_NEWADDR` passes its IFA_F_* flags
(`ifa_flags`, replaced by the IFA_FLAGS attribute when present) to
`AdminHandle::add_ipv4_flags`, an IPv6 one passes them with the lifetimes of
IFA_CACHEINFO and IFA_RT_PRIORITY to `AdminHandle::add_ipv6`;
IFA_F_NOPREFIXROUTE adds the IPv4 address without
the kernel's metric-0 prefix route (`fib_add_ifaddr`, via
`iface::add_addr_with` / `ifaddr::iface_add_addr_with`), and removing an
address removes only the kernel's own prefix route (metric 0,
RTPROT_KERNEL), never another owner's route to the prefix
(`fib_del_ifaddr`). For addresses sharing a prefix on one
interface, the first address owns its kernel route and preferred source.
The others are secondary ones: they come behind all primary addresses and
have IFA_F_SECONDARY in RTM_NEWADDR. Removing a secondary preserves the route.
With the primary go the secondary ones of its prefix (RTM_DELADDR for each,
theirs first), unless `net.ipv4.conf.{all,<dev>}.promote_secondaries` is set:
then the first of them is the primary now (RTM_NEWADDR), respecting its
prefix-route flag. `RTM_NEWNEIGH`/`RTM_DELNEIGH` update IPv4 ARP or
IPv6 NDP state through the same interface-bound authority. IPv4 neighbours
live in `arp_cache`, the table resolution uses: the RTM_GETNEIGH dump lists
it with each entry's NUD state (NDA_LLADDR only for a valid entry, NDA_PROBES,
NDA_CACHEINFO, `neigh_fill_info`), as `/proc/net/arp` does, and RTM_NEWNEIGH /
RTM_DELNEIGH write it (`arp_cache::insert` / `arp_cache::remove`), with the
namespace's next-hop cache, releasing frames queued on the neighbour.
The stack-daemon launcher performs delegation as a kernel-held transfer from a
successful `StackAttachReply` to a route socket in the attaching task's fd
table. The Linux syscall surface never accepts raw admin-handle bytes.

Successful mutations emit kernel-originated sequence-zero notifications to
the Linux rtnetlink multicast group for the changed object (link, neighbor,
IPv4/IPv6 address, or IPv4/IPv6 route). Address and route notifications use
the family-specific IPv4 or IPv6 group. That about an IPv4 route has what the
table has of it, its next hops among it, and not the attributes of the request
(`rtmsg_fib`): `add_ipv4_route` and `del_ipv4_route` return it as a
`netlink_route::RouteEvent`, with the mask of its group, for the caller to send. The
flags of the message are those of `fib_table_insert`: `NLM_F_CREATE`, with
`NLM_F_EXCL` for the first route of a prefix, type of service and metric and with
`NLM_F_APPEND` for one appended to others, or `NLM_F_REPLACE` for one that takes the
place of another. A replacement by the very same route changes nothing and is
not told. That about an IPv6 route is of the table too (`inet6_rt_notify`,
`rt6_fill_node`), with the flags that `fib6_add_rt2node` gives it: `NLM_F_CREATE`, with
`NLM_F_EXCL` for the first route of a prefix, `NLM_F_APPEND` for one beside others and
`NLM_F_REPLACE` for one in place of another. A route with several next hops is one
message, and a next hop that joins or leaves such a route is told as the route that it
is part of (`ip6_route_mpath_notify`, `__ip6_del_rt_siblings`). A request that names a
next hop twice is `EEXIST` and changes nothing (`ip6_route_info_append`). One that the kernel
takes away says why in `RTA_DEL_REASON`: 1 at the end of its lifetime, 2 when a router
withdrew it. Link notifications contain the
complete post-mutation interface snapshot (flags including `IFF_LOWER_UP`,
operstate, carrier, address, MTU, queue metadata, and statistics), rather than
echoing the caller's partial `RTM_SETLINK` request. Only sockets subscribed
through `nl_groups` or `NETLINK_ADD_MEMBERSHIP` receive them.
`build_replies_and_notifications_in(net_ns_id, datagram, admin, options) ->
(replies, notifications)` builds the one of a create once the device is set up
(`rtmsg_ifinfo`), which names the device it made (also from a `"<kind>%d"`
pattern). With `IFLA_MASTER` that one goes to the event sink before the device gets its
master, and the master is a change of its own (`rtnl_newlink_create`). Every other change of a link, and its end, goes to the event sink as it
is made: a request with several changes sends a message for each, and
`netif_state_change` at its end for a group, options of the device's kind,
`IFLA_AF_SPEC` or `IFLA_XDP`, also where a later attribute was refused
(`do_setlink`). An RTM_DELLINK is the deleted device's
ifinfo, closed (`unregister_netdevice_many_notify`), not the request. The
older `successful_mutation_notifications_in(net_ns_id, datagram, replies)`
re-derives every notification from the requests. What asks for the state that the
device has already sends none.

`iface::flags` has the flags of a device. An entry holds those that nothing else
tells: which of `IFF_BROADCAST`, `IFF_LOOPBACK` and `IFF_POINTOPOINT` it was set up
with (`flags::setup_as`), `IFF_MULTICAST`,
`IFF_NOARP`, `IFF_DEBUG` and the others that `__dev_change_flags` takes over,
and which of `IFF_PROMISC` and `IFF_ALLMULTI`
programs have set (`dev->gflags`). `NetIfaceSnapshot::flags()` is `dev->flags`,
where these two tell of any reference, and `get_flags()` is `netif_get_flags`,
where they tell of programs only; `bonding::dev_flags` adds `IFF_MASTER` and
`IFF_SLAVE`. `flags::change(admin, LinkFlags)` is `netif_change_flags` for
RTM_SETLINK, RTM_NEWLINK and `SIOCSIFFLAGS` (`change_loopback` for the `lo` of a
namespace): the noted flags, then `IFF_UP`, then one reference each on the
receive mode. `ifi_change` names the flags a request is about, and 0 is all of
them unless `ifi_flags` is 0 as well. It returns the flags that changed, which the
RTM_NEWLINK that it sends has in `ifi_change`; replies have 0 there, and a message about a
device that comes or goes has ~0. If the device does not open, its errno is the
answer, the noted flags stay and nobody is told. A device with `IFF_NOARP`
(`flags::is_noarp`) asks for no neighbours and detects no duplicate addresses: each
neighbour has the device's own address, unless one was set by hand. A change of the
flag forgets all neighbours of the device (`neigh_changeaddr`).

Tun, WireGuard and xfrm devices have the flags of their Linux drivers and the type
`ARPHRD_NONE` (`flags::setup_headerless`, `NetIfaceSnapshot::is_headerless`): no
link-layer header and no address, which `NetIfaceSnapshot::dev_addr()`, link messages,
`SIOCGIFHWADDR` and sysfs show; to set one is `EOPNOTSUPP`. `iface::DevType` holds the
type, the length of the address and whether there is a header; `set_dev_type` gives a
device the flags of its type as well. `TUNSETLINK` changes the type of a tun device but
not that it has no header. In the stack a frame of such a device still begins with an
Ethernet header, which the device takes off and puts on. Packet sockets see the
packet without it: SOCK_RAW and SOCK_DGRAM get the same bytes, `sll_halen` is 0, a
received packet is `PACKET_HOST`, a classic filter has both headers at the start of the
packet, and `packet_snd` takes a packet as the device sends it, with the protocol of the
sockaddr or, for SOCK_RAW without one, of the packet (`ip_tunnel_parse_protocol`).
A bridge, macvlan, ipvlan and MACsec take only devices of the type `ARPHRD_ETHER`. A
bond is of the type of its slaves (Bonding devices). The multicast groups of a device have
hardware addresses, by which it filters, if it is of the type `ARPHRD_ETHER`, and are
loaded again when its type changes (`ip_mc_remap`, `ipv6_mc_remap`); one without
`IFF_MULTICAST` joins no group of the routers.

`iface::attrs::store(key, attr, data, asks)` is a write to a file of
`/sys/class/net/<dev>/` (`netdev_store`): `data` is a number as `kstrtoul` reads it, or
the bytes of `ifalias` (`netif_set_alias`; at most 255, up to a NUL). `asks` says
whether the writer has CAP_NET_ADMIN over the network namespace of the device, and,
with `None`, over the host, which `tx_queue_len`, `gro_flush_timeout` and
`napi_defer_hard_irqs` need as well. The rest runs under the RTNL. `flags` are taken as
`dev_change_flags` takes them, `carrier` is for devices with `ndo_change_carrier`
(`set_change_carrier`: dummy, tun and tap) and `proto_down` for macvlan and VXLAN devices; another device
says `EOPNOTSUPP`. `gro_flush_timeout`, `napi_defer_hard_irqs` and `threaded` are set for
the device and for each of its NAPI instances, and a new instance begins with them.
`napi::CompletionDeferral::complete` is `napi_complete_done`: it hands the stack what GRO
holds of the CPU, says whether the driver may enable the interrupt, and after how long the
instance is to be polled again without one. After a poll that did something,
`napi_defer_hard_irqs` completions leave the interrupt off for `gro_flush_timeout`
nanoseconds each; with the timeout alone there is one such poll while GRO holds a flow. A
timer to come leaves in GRO what is held since this jiffy (`gro_flush_normal`). The
Atlantic driver, which registers its instances, completes them so; as in Linux it enables
the interrupt whatever the answer is, and the timer's polls come on top.
RTM_SETLINK takes `IFLA_IFALIAS`, `IFLA_CARRIER` and `IFLA_PROTO_DOWN` through the same
functions, and a link message has the alias.

`iface::link_settings(name)` is the speed and duplex that a device's driver tells
(`netif_get_link_ksettings`), which `/sys/class/net/<dev>/speed` and `duplex` show. A
network card has what its driver told last, veth and tun 10 Gbit/s, a bond the sum of its
slaves, a bridge the speed of its fastest port that is up, and VLAN, macvlan, ipvlan and
VXLAN devices those of the device below. `lo`, dummy, WireGuard, xfrm, MACsec and wireless
devices have none (`None`, and `EINVAL` in sysfs).

Creation and replacement honor Linux `NLM_F_CREATE`, `NLM_F_EXCL`, and
`NLM_F_REPLACE` semantics per object, with the errnos of the Linux handler:
an existing address is `EEXIST` under `NLM_F_EXCL` or without
`NLM_F_REPLACE`. IPv4 routes of one table, prefix, type of service and metric
are one entry, whatever device they go out of (`fib_table_insert`): under
`NLM_F_EXCL` another is `EEXIST`, `NLM_F_REPLACE` puts it in the place of the
first, `NLM_F_APPEND` behind them, no flag before them, and the very same route
twice is `EEXIST`. The device of a new route has to be up (`ENETDOWN`) and its
gateway on the link of that device by another route (`fib_check_nh`: `ENETUNREACH`,
or `EHOSTUNREACH` for IPv6), but for a link-local one and with `RTNH_F_ONLINK`;
a request without `RTA_OIF` is for the device that the gateway is reached through,
or a delete for the first route that it names. The connected route of an address
with a peer (`IFA_ADDRESS`) leads to the peer (`fib_add_ifaddr`), which can be a
gateway then. The preferred source of an IPv4 route has to be an address of the
namespace (`EINVAL`), and an encapsulation is `EOPNOTSUPP`. A new IPv4 route needs
`NLM_F_CREATE` (`ENOENT`) while a new address or IPv6 route does not (only an IPv6
`NLM_F_REPLACE` of a missing route is `ENOENT`); a missing neighbor needs
`NLM_F_CREATE` (`ENOENT`) and an existing one is `EEXIST` only under
`NLM_F_EXCL` (`neigh_add`). Deleting a missing route returns `ESRCH`
(`fib_table_delete` / `ip6_route_del`), a missing address `EADDRNOTAVAIL`
(`inet_rtm_deladdr` / `inet6_addr_del`), a missing neighbor `ENOENT`.
Address and route requests for a family other than IPv4/IPv6 return
`EOPNOTSUPP`; neighbor requests for such a family return `EAFNOSUPPORT`.
`RTM_SETLINK` resolves the device by positive ifindex or, with ifindex 0, by
`IFLA_IFNAME` (neither: `EINVAL`; unknown: `ENODEV`). `RTM_NEWLINK` on an
existing device returns `EEXIST` under `NLM_F_EXCL` and `EOPNOTSUPP` under
`NLM_F_REPLACE`; for a missing device it returns `ENODEV` without
`NLM_F_CREATE`. An invalid (multicast or all-zero) `IFLA_ADDRESS` returns
`EADDRNOTAVAIL`.

**Routing tables.** `route` keeps the IPv4 routes of a namespace in one trie
over address prefixes for each table (`prefix_trie`), the routes of one prefix
by metric. A lookup reads the tables of the policy rules that the packet matches,
by default local (rule 0), main (32766) and default (32767), and the first one
with a route answers (`fib_rules_lookup`); a table that no rule names is not
read, and as long as the rules are the default ones no rule is looked at. Within a table the longest prefix wins, then a route for the type
of service of the packets (`rtm_tos`), then the lowest metric; SO_DONTROUTE takes
no route of universe scope. RTM_DELROUTE takes the first route that has the type of service, and the
type, scope, preferred source, metric, gateway, device and protocol as far as
the request names them. The routes out of a device, but for those to addresses
of this host (scope host), go when it is set down
(`fib_sync_down_dev`, `fib_flush`), and those to the prefixes of its addresses
come back when it is up (`fib_add_ifaddr`); a request that gives an address to a
device that is down makes no route. A route out of a device without carrier
(RTNH_F_LINKDOWN) goes unused only where
`net.ipv4.conf.<dev>.ignore_routes_with_linkdown` is set. Of several default
routes of one metric a packet from here takes the first whose gateway has not
failed to answer, and while all have, each in turn (`fib_select_default`); a
forwarded packet takes the first (`ip_mkroute_input`). LINUX-GAP: Linux also
passes by a gateway that is being asked for its address, for new flows only;
here packets are looked up one by one. A lookup takes at most 33 steps however many routes there are, and allocates
nothing but its result. Dumps, `route_list_in` and `/proc/net/route` (which
lists main only) are in the order of `fib_table_dump`: tables by ID, addresses
ascending, and of the prefixes that start with one address the longest first. A
table exists from its first route until its namespace ends; where there are 256,
512 and so on, those without a route that no rule names go when another is made.
Table numbers have 32 bits
(`RTA_TABLE`, `FRA_TABLE`), and table 0 in a route request is main.

**Metrics of a route.** `route::metrics::Metrics` are the values of RTA_METRICS, each
with a lock (`RTAX_LOCK`). A route of either family keeps those of its RTM_NEWROUTE,
within the bounds of `ip_metrics_convert`, which refuses an unknown one (`EINVAL`),
and dumps and RTM_GETROUTE show them. RTM_DELROUTE of an IPv4 route compares the ones
that it names (`fib_metrics_match`), and two IPv4 routes that differ in them are two
routes (`fib_find_info`). `tcp::dst` gives them to the connections that take the
route: `RTAX_ADVMSS` and `RTAX_MTU` bound the segments, `RTAX_INITCWND` is the first
window that is sent and `RTAX_INITRWND` bounds the first one that is offered, both in
segments, `RTAX_WINDOW` is the most that is ever offered unless `TCP_WINDOW_CLAMP` says
it, `RTAX_QUICKACK` has every segment acknowledged, a locked `RTAX_RTO_MIN` is the
shortest timeout, and `RTAX_CC_ALGO` is the congestion control, which a socket may
change unless it is locked (`EPERM`).
Two count for every packet of the host that takes the route
(`route::metrics::PacketMetrics`), datagrams, ICMP messages and segments alike.
`RTAX_MTU` is the MTU of the way instead of that of the device
(`ip_dst_mtu_maybe_forward`, `ip6_mtu`): an ICMP error that says less counts before it,
and a locked one changes with no error for IPv4 and lets its packets be fragmented on
their way, 576 bytes through a gateway if it has no number. What an IPv4 route says
holds for forwarded packets too, over IPv6 only a locked MTU does. When the MTU of a
device changes, an IPv6 route through it that had all of the old one, or has more than the
new one, takes the new one, and so do the path MTUs of single destinations
(`ipv6::route::mtu`, `rt6_mtu_change`); a locked one stays. `RTAX_HOPLIMIT` is
the TTL or hop limit where the socket names none (`ip4_dst_hoplimit`,
`ip6_dst_hoplimit`).

**What is known of a path.** `tcp::metrics` keeps, by namespace, source and
destination, what the last connections between two addresses found out
(`tcp_metrics_hash`): the round trip and its variation, the congestion window, its
threshold and the reordering. A connection says so when `tcp::tw` takes it over or it
closes from LAST-ACK (`tcp_update_metrics`), and only one that was open has a say. The
next connection takes the threshold and the reordering, and its first timeout from the
round trip if that is longer than the one of its handshake (`tcp_init_metrics`). The
values begin with those of the route; one that the route locks stays, and a locked
`RTAX_CWND` is the most that the window may be. The table has 16384 chains (8192 on
a machine with less than 512 MiB) of six entries at most, of which the oldest goes for
a new one, and an entry holds for an hour. With `net.ipv4.tcp_no_metrics_save` a
connection neither adds nor changes one, and with `tcp_no_ssthresh_metrics_save`, which
is on, none keeps or takes a threshold. The generic netlink family `tcp_metrics` (id
0x1C, resolved by name) shows the entries of the caller's namespace (`GET`, also as a
dump) to anyone, and deletes those about one address or all of them (`DEL`) for a
caller with CAP_NET_ADMIN in the initial user namespace.

**Routes with several next hops.** RTA_MULTIPATH gives a route next hops, each
with a device or a gateway that is checked as that of a route with one, its own
RTNH_F_ONLINK and a weight of 1 to 256. An IPv4 one is one route (`route::Hop`):
a flow takes the next hop that its hash falls to by the weights
(`fib_select_multipath`), but one for a device that one out of that device, and
one that has a source address already one that would have given it that. The hash
is that of `multipath`, by `net.ipv4.fib_multipath_hash_policy` 0 to 3 as below
(0 is the addresses alone) and `fib_multipath_hash_fields`; a forwarded packet
goes by what is in it, an ICMP error by the packet that it is about, and a TCP
connection is looked up again once its port is chosen where ports count. With
`fib_multipath_use_neigh` a next hop whose neighbour does not answer gets no flow.
One whose device is down is dead until that is up again, and the route goes with
the last of them, or when one of the devices is unregistered. Strict `rp_filter`
takes any of the devices. RTM_DELROUTE compares the next hops in their order as
far as the request names them; without RTA_MULTIPATH a device or a gateway is
compared with the first. To IPv6 the request adds one sibling for each next hop,
each of which needs a gateway (`ip6_route_multipath_add`); if one is refused,
those before it go again. All this needs CAP_NET_ADMIN over the namespace: a
handle delegated for one interface neither adds, replaces nor deletes such a
route. LINUX-GAP: tunnels (RTA_ENCAP) are `EOPNOTSUPP`.

**IPv4 routes through a router with an IPv6 address.** RTA_VIA names the router with its
family (`fib_gw_from_via`), for the route, for one of its next hops, and in messages if
it has an IPv6 address; RTA_GATEWAY beside it is `EINVAL`, and so is RTA_VIA for an IPv6
route. The device and the router are checked as for an IPv6 route
(`fib_check_nh_v6_gw`). An object with an IPv6 gateway serves IPv4 routes too. Packets
get the hardware address of the IPv6 neighbour (`ip_neigh_gw6`), and their source address
is one of another device if the link has none (`inet_select_addr`). `/proc/net/route`
shows no gateway for such a route. Routes, what a lookup returns, connections and all
who send IPv4 packets have the next hop with its family (`route::Gateway`), and the
neighbour is looked for among those of that family (`arp_cache::lookup`,
`tcp_stack::neigh_output_on`: `ip_neigh_for_gw`). No IPv4 address has another meaning:
255.0.0.1 to 255.255.255.254 are gateways and destinations like others.

**Who hears of a change** (`nlmsg_notify`). The messages about the routes, rules, IPv4
addresses, namespace ids and next hop objects that a request changed have the port of
its sender and its sequence number. With NLM_F_ECHO the sender gets them as answers,
before the ACK, and does not hear them as a listener too; so it is for a device that the
request made or deleted. Messages about neighbours, IPv6 addresses and a device that
only changed name nobody and are not echoed, as in Linux. As many answers are kept as the
sender's receive buffer holds, and one more, for which it hears `ENOBUFS`. RTNLGRP_TC
hears of qdiscs (`qdisc_notify`), in one datagram: RTM_DELQDISC of the one that went and
RTM_NEWQDISC of the one that came in its place, with NLM_F_REPLACE, or of the one whose
parameters changed. The default qdiscs that a device gets by itself are told of to nobody.
Classes are those of `mq`, which no request changes, and there are no filters.

**Next hop objects** (`nexthop`, `ip nexthop`). RTM_NEWNEXTHOP makes one with a
number of the namespace, or the next free one if it asks for none: a device with or
without a gateway, a blackhole, the other end of a tunnel (NHA_FDB), or a group of
others with a weight of 1 to 65535 each (NHA_GROUP). A group is not in a group, a
blackhole only alone, and the ends of tunnels only with each other. The device has
to be up and to have carrier, and the gateway is checked as that of a route.
NLM_F_REPLACE has an object say something else, in its groups too; a group never
takes the place of an object that is none, nor the other way round. RTM_DELNEXTHOP
takes the object out of its groups, and a group goes with its last member. So do the
objects of a device that is set down, loses its carrier or is unregistered
(`nh_netdev_event`), without a message, and all with their namespace. RTM_GETNEXTHOP
answers for one number, or dumps them in the order of these, by family, device,
master (NHA_MASTER) or groups alone (NHA_GROUPS), with the packets of each member if
asked (NHA_OP_FLAGS); where these are more than an attribute holds, the request is
`EMSGSIZE`, and so ends a dump. RTNLGRP_NEXTHOP hears of what is made, changed and deleted: of an
object that goes, then of the groups that lose it, first of the one that got its members
or lost one last (`remove_nexthop_from_groups`), and of the IPv6 routes of each right
behind it. All but the reading needs CAP_NET_ADMIN over the namespace. An object counts
towards the 65536 addresses, routes and rules that a namespace other than the initial
one has at most, and so does each member of a group. Linux has only the memory for a
bound; here the number bounds the time that a change of a table takes with interrupts
off, beside the charge to the memory cgroup.
LINUX-GAP: tunnels (NHA_ENCAP) are `EOPNOTSUPP`.

**Groups that keep a flow where it is** (`nexthop::resilient`, NHA_GROUP_TYPE 1). The
hash of a flow names one of the 1 to 65535 buckets of the group (NHA_RES_GROUP, only
given when the group is made), and the bucket leads to a member. Each member is to have
as many buckets as its weight says. When members or weights change, those without a
member move at once, and so do idle ones of a member with too many: the ones no packet
took for the idle timer (120 s) or since they moved last. A bucket in use moves only once
the group was unbalanced for longer than the unbalanced timer, if that is not 0. Later
moves are made by one delayed work, at the first time that a bucket may move but not
within half a second, and RTNLGRP_NEXTHOP hears of each (RTM_NEWNEXTHOPBUCKET).
RTM_GETNEXTHOPBUCKET shows one bucket, or dumps them by group, member, device or master.
A packet reads its bucket without a lock. The buckets change with the lock of the
namespace's objects held, one group at a time.

**Tunnels over IPv6** (`vxlan::v6`, `vxlan_xmit_one`). A vxlan device with an IPv6
address of its own (IFLA_VXLAN_LOCAL6) or of the other end (IFLA_VXLAN_GROUP6) sends and
receives over IPv6, any other over IPv4. It has no address of the other family, and only
one over IPv6 has a flow label (`EINVAL`); an entry of its forwarding table with an
address of the other family is `EAFNOSUPPORT`. A device that sends to a group, or from a
link-local address, needs the device to send out of (`EINVAL`), on which IPv6 is not
disabled (`EPERM`), and two devices of a namespace do not get the frames of one VNI on one
port over one family (`EEXIST`). The MTU is no more than that of the device below less 50
bytes, or 70 over IPv6 (`vxlan_config_apply`). The packet around a frame has the
device's address as its source, or the one that the route gives; the device's TTL, or the
hop limit of the route or else of the device below, or 1 for a group; the device's flow
label, or that of the frame's packet (IFLA_VXLAN_LABEL_POLICY); and the
device's traffic class, or that of the frame's packet if the device has 1. The congestion
bits are those of the frame's packet, over IPv4 too (`INET_ECN_encapsulate`). The UDP
checksum is sent, unless the device has IFLA_VXLAN_UDP_ZERO_CSUM6_TX, and a datagram
without one is taken only for the port of a device with IFLA_VXLAN_UDP_ZERO_CSUM6_RX.
A packet that does not fit the path is dropped, not cut into fragments.

**Addresses behind a tunnel** (`vxlan::object`). An entry of a vxlan device's forwarding
table leads to a group of the other ends of tunnels in place of a remote (NDA_NH_ID,
`bridge fdb add ... nhid`), of the family of the device's own remote (`EAFNOSUPPORT`).
Each flow goes to the end that its hash falls to, and to the UDP port of that if it has
one (NHA_DST_PORT). The entry is not learned over, and a device that learns drops frames
from its address (`vxlan_snoop`), but notes that this was seen. An entry with neither
NUD_PERMANENT nor NUD_NOARP ages like a learned one, and goes when the device is set down.
A request without NLM_F_REPLACE for one that is there changes its state, and one with it
the group; another remote never takes its place. Listeners hear of all this, but not of
the entries that go with their group (`vxlan_nexthop_event`, `vxlan_fdb_nh_flush`).

**Routes through an object.** RTA_NH_ID gives a route of either family the next hops
of an object, in place of a device, a gateway or RTA_MULTIPATH; with one of these, or
where there is no such object, the request is `EINVAL`, as it is for an object that
cannot serve the route (`fib_check_nexthop`, `fib6_check_nexthop`): the end of a
tunnel, an IPv4 one for IPv6, a group or a gateway for a route of scope host. An
object is not replaced by one that its routes, or those of its groups, cannot take. A
packet takes the member of a group that its hash falls to by the weights
(`nexthop_select_path_hthr`), or another one while the neighbour of that one does not
answer, and one for a device a member out of that device. An object that is a
blackhole refuses the packets with `EINVAL`. An IPv6 route none of whose routers
answers is passed by while there is another one; the neighbours tell it when one
fails or answers, as they tell a route with a gateway of its own, and
`router_probe_interval` is that of the device of each. When an object says something else
or goes, whoever keeps a way of its routes looks it up again (`nh_rt_cache_flush`), and the
path MTUs behind those and what the next hop redirected are forgotten
(`fib_nh_common_release`). A route goes with
its object, whatever its type, and is deleted by the number of the object or without
a next hop; it needs CAP_NET_ADMIN over the namespace. What is done for all routes
looks at the members of an object once, however many of the routes lead through it,
and a lookup finds a member by its device without looking at each. A lookup asks the
route and its object alone: `FibAlias::nh` and `Group::nh` hold that, and what a
lookup returns has the one next hop instead. Messages have RTA_NH_ID, and with
`net.ipv4.nexthop_compat_mode` (1, and each namespace has its own) also what the object
says. The metrics are those of the route, whatever the object. A group with more next
hops than fit one attribute ends a dump with `EMSGSIZE` (`nexthop_mpath_fill_node`), and
is without them in what the listeners are told. In that mode RTM_NEWROUTE with
NLM_F_REPLACE tells each route through an object that was replaced, and RTM_DELROUTE
each IPv6 one through an object that is gone. The routes of the object come first, then
those of its groups, from the one on that got its members last; of each the IPv4 ones, and
then the IPv6 ones, of which the one that was added last is the first (`f6i_list`). The
objects of a device go from the one on that was made last (`nexthop_flush_dev`).

**Routes that refuse packets.** A route of type blackhole, unreachable or
prohibit in either family answers a lookup with `EINVAL`, `EHOSTUNREACH` or
`EACCES` (`fib_props`), which a socket gets and a forwarded packet's sender hears
of as below, and one of type throw leaves the packets to the next rule. An IPv4
one has no device, and a request that names a device, a gateway or several next
hops for it is `EINVAL`; an IPv6 one is a route out of lo whatever it names, with
metric 1024 unless given. Adding and deleting one needs CAP_NET_ADMIN over the
namespace. A socket bound to a device passes them by, as in Linux: to IPv4 the
destination is then on the link. Dumps show `rtm_type` as the request gave it,
RTM_DELROUTE of an IPv4 route compares it, `/proc/net/route` marks unreachable
and prohibit with RTF_REJECT and `*` as the device, and `/proc/net/ipv6_route`
each with RTF_REJECT.

**Counters.** Each network namespace counts its IPv4 packets where v7.4 does (`ip_mib`, the
lines `Ip` of `/proc/net/snmp` and `IpExt` of `/proc/net/netstat`): as they come in and their
header is looked at (`ip_rcv_core`), when no way in or on is found (`ip_error`), when they are
passed on, given to a protocol, sent by this host (`__ip_local_out`), refused by a rule on
their way out, and when they leave (`ip_finish_output2`), each fragment for itself. Packets
that this host sends to itself without a frame on `lo` count as if there were one.
A packet of this host that a netfilter rule or the device refuses at once counts in
`OutDiscards` (`ip_send_skb`, `ip6_send_skb`), but for those of TCP connections, IGMP and
neighbour discovery, and so does one that there is no memory for (`packet_memory`;
`__ip_append_data`). A received one with options that cannot be copied counts in `InDiscards`
(`ip_rcv_options`).

**Policy rules.** `fib_rules` keeps the rules of a namespace, for each address
family with its routes and under their lock. A rule names packets by source and
destination prefix, input device (`lo` for packets of this host), output device,
mark and mask, type of service or DSCP, user, protocol and ports, and with
`FIB_RULE_INVERT` it is for all others. It leads them to a table, to a rule
further on (`FR_ACT_GOTO`), to the next (`FR_ACT_NOP`), or refuses them:
blackhole is `EINVAL`, unreachable `ENETUNREACH`, prohibit `EACCES`. A route to a
prefix no longer than `FRA_SUPPRESS_PREFIXLEN`, or out of a device of the group
`FRA_SUPPRESS_IFGROUP`, is left out. `RTM_NEWRULE` without a priority goes ahead
of all but the first rule (`fib_default_rule_pref`); several rules may have one
priority, but no two alike under `NLM_F_EXCL` (`EEXIST`). `RTM_DELRULE` takes the
first rule with all that the request names (`rule_find`), a default one too, else
`ENOENT`. Both need CAP_NET_ADMIN and tell RTNLGRP_IPV4_RULE. There are no VRF
devices: `FRA_L3MDEV` is `EINVAL`, as without CONFIG_NET_L3_MASTER_DEV. No tunnel
here keeps its key beside a packet, so a rule with `FRA_TUN_ID` matches none.
A rule is for the device of its namespace that has the name now, as programs see it:
one that is renamed or moves away is the rule's no longer (`detach_rules`), and
`FIB_RULE_IIF_DETACHED` or `FIB_RULE_OIF_DETACHED` shows a rule without a device.

What the rules see of a packet is `route::Flow4`. A socket gives its mark, user,
type of service, bound source, protocol and ports (`route::SocketFlow`): TCP with
its connection, whose way is looked up again when SO_MARK or IP_TOS change
(`tcp::core::set_route_by`) and when a segment stays unanswered (`dst_reset`,
after `tcp_retries1`), UDP, ping and raw sockets with each message, and
their callers get the errno of a rule that refuses it. A passive connection goes
by the mark and the user of its listener. A packet that came in gives its device,
header, ports (none for a fragment) and mark; a forwarded one that a rule
or a route refuses is answered with ICMP net unreachable, host unreachable or,
for `EACCES`, communication prohibited, and one for a blackhole not at all
(`ip_error`).
`rp_filter` looks up the packet turned around, with its mark where
`net.ipv4.conf.{all,<dev>}.src_valid_mark` is set. RTM_GETROUTE answers for the
mark, user, protocol, ports and input device that it names.

`ipv6::route` keeps the IPv6 routes of a namespace in the same kind of tree for
each table (`ip6_fib.c`). The rules for IPv6 are a list of their own, which
requests of family AF_INET6 change and RTNLGRP_IPV6_RULE is told: local (0) and
main (32766) by default (`fib6_rules_net_init`). They name packets by the same
and by the flow label with its mask; one that leads to a table names it and
makes it if need be, and one for some sources with `FIB_RULE_FIND_SADDR` leads a
packet without a source to a route only if the address picked for that is one of
them (`fib6_rule_saddr`). The kernel's own routes and those of Router
Advertisements are in main. A redirect belongs to the routes of the tables that
packets for its destination are looked up in. A new route's gateway is looked for
in the route's own table and then in those of the rules (`ip6_route_check_nh`).
Dumps show the tables by their number, `/proc/net/ipv6_route` all of them.

Within a table the longest prefix wins, then the lowest metric, then the router
preference; a route that has expired, or whose router does not answer, leaves it
to the next and to shorter prefixes. Routes are listed with each prefix after
those within it, so the default route is last (`fib6_walk`). Routes of one
prefix and metric through gateways are siblings: each packet takes one by a hash
of its flow (`fib6_select_path`, `multipath`): `net.ipv6.fib_multipath_hash_policy`
0 takes the addresses, flow label and protocol, 1 the addresses, protocol and
ports, 2 as 0 what a tunnel (IP in IP, GRE) carries, and 3 what
`net.ipv6.fib_multipath_hash_fields` names; an ICMPv6 error goes by the packet it
is about. Both directions of a flow have one hash, which starts from
`net.ipv4.fib_multipath_hash_seed`, or from a random number of this boot where
that is 0. RTM_GETROUTE shows them as one route with
RTA_MULTIPATH, NLM_F_REPLACE replaces them all, and RTM_DELROUTE without a
gateway removes them all. Under `NLM_F_EXCL` a route of the same prefix and
metric is `EEXIST`, and one to the same next hop always (`fib6_add_rt2node`). A
delegated `AdminHandle` changes no route out of another interface (`EPERM`).
The flow of a packet sent from here (`route::Flow6`) has the source that its
socket is bound to, or none, so that the device, its address as the source and
the next hop come from one route. It has the mark and the user of the socket,
its protocol and ports, and the traffic class of IPV6_TCLASS, which for TCP is
that at connect(2) and none for a passive connection.
That of a packet that came in has the device, addresses, flow label,
traffic class, and the protocol and ports behind the extension headers (no ports
for a fragment). A socket gets the errno of a rule that refuses its packets; a
forwarded packet is answered with no route, with communication prohibited for
`EACCES`, and for a blackhole not at all (`ip6_rt_init_dst_reject`). A lookup for
a device takes a route out of that device if there is one, and a TCP socket bound
to a device takes no other.

Link kinds (`netlink_route::link_ops::RtnlLinkOps`, Linux `rtnl_link_ops`;
built in: `bond`, `bridge`, `macsec`, `vlan`, `wireguard`, `xfrm`) follow `rtnl_newlink`: `IFLA_LINKINFO` /
`IFLA_INFO_KIND` selects the ops (`rtnl_link_ops_get`) and their `validate`
runs on the request (`link_ops::LinkReq`: `IFLA_IFNAME`, `IFLA_LINK`,
`IFLA_ADDRESS` as a MAC and as given (`address_raw`), `IFLA_MTU`, the
header's `ifi_index` (`ifindex`, the index a created device must get), plus
`IFLA_INFO_DATA`) before the device lookup; a failing op's
`link_ops::set_extack` text becomes the extended ACK.
`IFLA_INFO_DATA` for an existing device goes to its own kind's
`changelink`, else `EOPNOTSUPP`; `IFLA_INFO_SLAVE_DATA` goes to the kind of
its master (`link_ops::RtnlSlaveOps`: `bond`, `bridge`), else `EOPNOTSUPP`. Creating (`NLM_F_CREATE`, no device) is
`EOPNOTSUPP` with `IFLA_MAP` / `IFLA_PROTINFO` or without a kind ("Unknown
device type"), needs CAP_NET_ADMIN over the namespace (`EPERM` for a
handle delegated for one interface), runs `newlink`, then
`rtnl_configure_link`'s IFF_UP; a device that fails to open is removed with
`dellink` and the open's errno returned. `RTM_DELLINK` finds the device by
ifindex or `IFLA_IFNAME` (unknown: `ENODEV`; neither: `EINVAL`) and calls
its kind's `dellink` (`EOPNOTSUPP` without one); with only `IFLA_GROUP` it
deletes every device of that group in the namespace (`rtnl_group_dellink`:
group 0 `EPERM`, a member without `dellink` `EOPNOTSUPP` before any goes,
no member `ENODEV`). Link dumps carry `IFLA_LINK` (when it differs
from the device) and `IFLA_LINKINFO { IFLA_INFO_KIND, IFLA_INFO_DATA }`
(`rtnl_link_fill`) for a device with link ops, and an `IFLA_LINKINFO` kind
in a dump request filters to that kind's devices with
`NLM_F_DUMP_FILTERED` (`linkinfo_to_kind_ops`; an unknown kind does not
filter). A created device gets the request's `ifi_index` when it is
non-zero (`rtnl_newlink_create`: `dev->ifindex = ifm->ifi_index`; the kinds
register with `try_register_with_context`).

`IFLA_LINK` names a device of the request's network namespace (`ENODEV`
otherwise). A created device is in that namespace, or in the one that
`IFLA_NET_NS_PID` or `IFLA_NET_NS_FD` names, over which opener and sender need
CAP_NET_ADMIN (`EPERM`; `rtnl_link_get_net_capable`). The socket layer resolves
them through `LinkNets`. `IFLA_TARGET_NETNSID` names it by an id instead. More than
one of these attributes is `EINVAL`, and so is an id that names nothing.
`IFLA_LINK_NETNSID` is the namespace of the `IFLA_LINK` device, an id of the one that
the new device is made in.
`RTM_SETLINK` with one of them moves the device: it leaves its master and loses
its addresses and routes, the old namespace gets `RTM_DELLINK` and the new one
`RTM_NEWLINK`. `lo`, bridges, bonds and the devices of a wiphy
(`install_wireless_dev_hook`) do not move (`EINVAL`). The move, `RTM_DELLINK` and
the address requests hold `rtnl_lock`, and so does RTM_NEWROUTE. A process that has exited has no
namespaces but its PID and user ones: `IFLA_NET_NS_PID` is `ESRCH`, its
`/proc/<pid>/ns` files cannot be opened, and its pidfd's namespace ioctls are
`ESRCH`.

A network namespace calls others by ids (`netlink_route::nsid`, `net->netns_ids`).
`RTM_NEWNSID` gives one to the namespace that `NETNSA_PID` or `NETNSA_FD` names
(`EEXIST` for an id or a namespace that has the other), `RTM_GETNSID` asks for it,
also in the namespace that `NETNSA_TARGET_NSID` names, or lists all. The kernel
assigns the lowest free id where a message has to name a namespace
(`peernet2id_alloc`): `IFLA_LINK_NETNSID` of a device whose lower device or peer is in
another one (`RtnlLinkOps::get_link_net`), and `IFLA_NEW_NETNSID` in the `RTM_DELLINK`
of a device that moved. `IFLA_LINK` is the number of the lower device or peer in its
own namespace (`link_ops::dev_get_iflink`, also sysfs `iflink`). `RTNLGRP_NSID` hears
of each new id and of the end of one with its namespace, which is the first that the
others hear of that. `RTM_GETLINK`, `RTM_DELLINK` and the link and address dumps take
`IFLA_TARGET_NETNSID` (`IFA_TARGET_NETNSID`) for the namespace to look in, which the
sender must administer (`EACCES`). `IFLA_NEW_IFINDEX` is the ifindex that a device
that moves gets there (`ERANGE` below 1, `EBUSY` for one that a device there has).
Without it the device keeps its number if that is free there, and gets the next free
one if it is not. The `RTM_DELLINK` in the old namespace has the new number in
`IFLA_NEW_IFINDEX`.

The peer of a `veth` device takes its name, address, MTU, namespace, index and
flags from `VETH_INFO_PEER`; one that names no namespace is in that of the link
(`IFLA_LINK_NETNSID`, else the sender's). The peer is made and told of first. It does not
have the other end yet, so with `IFF_UP` the request is `ENOTCONN` (`veth_open`) and makes
no device. Both ends have carrier while both are up. The lower device of a `macvlan` is an Ethernet
device (`EINVAL` for `lo`), or the lower device of the macvlan that `IFLA_LINK`
names; stacks are limited to `MAX_NEST_DEV` (`EMLINK`). Its name is checked by
`dev_valid_name` and its MTU is at most that of the lower device (`EINVAL`),
which must have no other `rx_handler` (`EBUSY`). A `macvlan` goes with its lower device,
and a `vxlan` device when the one of `IFLA_VXLAN_LINK` ends or leaves the namespace.
That one is in the multicast group that the `vxlan` device sends to while the latter is
up (`vxlan/group.rs`); a group without it is `EINVAL`.

Each network namespace has its own lists of routes, rules and IPv6 addresses
(`per_net::PerNet`), so what one configures costs the others' packets nothing, and
they end with it. The registry has the initial namespace's devices first. A
namespace other than the initial one has at most 65,536 addresses, routes and
rules together (`ENOBUFS`) and 4,096 devices (`ENOMEM`), for the length of the
lists that are walked with interrupts off (§3.6e). The settings of a device
below `net.ipv4.conf` and `net.ipv6.conf` go with it, and start afresh when it
moves to another namespace or returns to the initial one.

The settings of IPv4 on a device are `narf_lib::sysctl::ipv4_conf`'s, by the numbers of
IPV4_DEVCONF_*; each has a file below `net.ipv4.conf`. Each network
namespace has its `all`, its `default` and its `lo`, and starts with what
`net.core.devconf_inherit_init_net` says (`devinet_init_net`); `forwarding` for all, which
is `ip_forward`, is written to its devices. A write to
`conf.default` reaches those too whose value nobody has set, until they have an
address (`devinet_copy_dflt_conf`, `ipv4_devconf_setall`). IFLA_AF_SPEC of a link message
has all 33 in the nest of AF_INET, before that of AF_INET6, and a link request sets them
after everything in the attribute has been checked (`netlink_route::af_spec`), each within
its bounds (`inet_devconf_policy`).
RTM_GETNETCONF for AF_INET (`netlink_route::netconf4`) answers for a device, `all` or
`default`, and `RTNLGRP_IPV4_NETCONF` hears of `forwarding`, `rp_filter`, `proxy_arp` and
`ignore_routes_with_linkdown` when a file or a link request changes them, and of a device that comes, gets
another name or goes; a dump for no family has IPv4 and then IPv6. A device whose MTU is
below 68 has no IPv4: its addresses and settings go.

Every device of a link kind goes with its network namespace, through its kind's
`dellink` (`default_device_exit_batch`), so a `veth` pair goes with the namespace
of either end, and a `vxlan` device goes with the one that it sends in. The other
devices return to the initial namespace, down and without addresses, routes or
master (`default_device_exit_net`). Devices leave before the namespace's protocol
state does.

A device has two names. Its key (`NetIfaceSnapshot::name`) is the kernel's own:
unique in the machine, never changed, and what drivers, the stack, `lookup` and
every table use. Its visible name (`NetIfaceSnapshot::ifname`, `dev->name`) is what
programs give and read. Both are the same text unless the key was taken when the
device was made; then the key is the name with `:` and a number, which no visible
name can be. A name that a program gives becomes a device with
`iface::dev_get_by_name(net_ns_id, name)` or `key_by_name`; one that it reads comes
from `ifname`, `ifname_of(key)` or, where the device may be a namespace's own `lo`,
`ifname_in(net_ns_id, key)`. This holds for rtnetlink, the device ioctls,
`SO_BINDTODEVICE`, ethtool, `nl80211`, WireGuard, firewall rules (`meta iifname`),
the devices of policy rules (`FRA_IIFNAME`, `FRA_OIFNAME`),
the files of bonds and VLANs, `/proc/net` and `/proc/sys/net/*/conf`.

The visible name belongs to the device's network namespace (`net->dev_name_head`):
two namespaces may each have an `eth0`, and a `%d` template counts the names of its
own. A device that moves to another namespace (`__dev_change_net_namespace`) keeps its
name. If a device there has it, the move is `EEXIST`, or takes the name or template
that `IFLA_IFNAME` gives. A device that returns from a namespace that ended is
called `dev<ifindex>` when its name is taken, or else the first free `dev%d`
(`default_device_exit_net`).

`iface::dev_change_name(net_ns_id, key, name)` renames a device, up or down, a
namespace's `lo` too: `RTM_SETLINK` / `RTM_NEWLINK` with an ifindex and
`IFLA_IFNAME`, and `SIOCSIFNAME`. The name, or what its `%d` template gives, has to
be valid (`EINVAL`, `ENFILE`) and free in the namespace (`EEXIST`). The device gets
`NET_NAME_RENAMED`, its directory in sysfs moves with the uevent `move`
(`DEVPATH_OLD`), and `NETDEV_CHANGENAME` and an `RTM_NEWLINK` follow. A notifier's
errno gives the old name back. A bond's `primary` is a name: the slave that loses
it is the primary no longer, and one that gets it is. A link request that asks for
several changes makes them in the order of `do_setlink`: namespace, address, MTU,
name, flags, master, queue length. One that fails leaves those before it.

Interface identity follows Linux `register_netdevice`. An ifindex belongs to the
network namespace (`net->ifindex`, `net->dev_by_index`): `lo` is number 1 in each,
and every other device takes the next unused one of its namespace, from 2 on, when it
registers (`dev_index_reserve`). It keeps the number while it is there, including
across a re-registration under the same name; a device known only to the frame-ring
registry gets one of the initial namespace on first sight. The link dump,
`SIOCGIFINDEX`, its inverse `SIOCGIFNAME`, `/sys/class/net/<dev>/ifindex`, socket
options, `sin6_scope_id`, `sockaddr_ll`, `sockaddr_xdp` and the BPF XDP attach path
all use that one number, each in the namespace of its socket or task. A name containing `%d` takes
the lowest unused number (`dev_alloc_name`): e1000 and virtio-net register as
`eth%d` and wireless drivers as `wlan%d`, each device under one name in both
registries (a driver needing its name before registering reserves it, and gives
it back when its bring-up fails; r8169, whose bring-up goes on after its probe,
reserves in the probe, so ports are numbered in probe order). A reserved name
reports `name_assign_type` 1 (`NET_NAME_ENUM`), as a `%d` one. The link dump lists
exactly one loopback, `lo`, and a running device reports `IFF_LOWER_UP`
(`dev_get_flags`). A device registers administratively down (no `IFF_UP`) and
with no address, as `register_netdevice` leaves it, while its driver reports
physical carrier independently; a distro network manager therefore finds it
unconfigured and may open it for DHCP. NARF's `lo` stays permanently up with
carrier. The first IPv4 address
configured on a device becomes the address the stack sends from; removing it
moves that to the next address, or none. The opt-in `qemu-net` feature is the
equivalent of Linux kernel IP autoconfiguration
(`ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off`): it brings the primary
virtio NIC up and configures that address and default route.

When `NETLINK_EXT_ACK` is enabled, a failed mutation carries
`NLM_F_ACK_TLVS` and a `NLMSGERR_ATTR_MSG` only where the Linux handler calls
`NL_SET_ERR_MSG`, with the handler's text (for example `inet_rtm_deladdr`'s
"ipv4: Address not found"); the bare `-EPERM` of the capability check carries
none. Address requests fail in the handlers' order: `inet_validate_rtm`
(prefix, then `IFA_LOCAL`) before the IPv4 device lookup, and IPv6 address
extraction before any lookup.
Without `NETLINK_CAP_ACK`, `nlmsgerr` echoes the complete offending request.
With CAP_ACK enabled the echo is header-only and marked `NLM_F_CAPPED`; any
extended-ACK attributes follow the capped request header.

Requests are walked as `netlink_rcv_skb` / `rtnetlink_rcv_msg` do: a message
without `NLM_F_REQUEST`, a control message, or one without even a one-byte
`struct rtgenmsg` is not processed (only `NLM_F_ACK` earns a zero ACK). A
`NLM_F_DUMP` request selects the Linux dumpit for `(family, type)`, falling
back to `AF_UNSPEC`; with none registered (for example `RTM_GETADDRLABEL`
outside `AF_INET6`, `RTM_GETMDB` outside `AF_BRIDGE`) the reply is
`NLMSG_ERROR(-EOPNOTSUPP)`. A dump that starts is never ACKed. The dumpit
validates the request exactly as its Linux counterpart (strictly when
`NETLINK_GET_STRICT_CHK` is set — `rtnl_valid_dump_ifinfo_req`,
`inet{,6}_valid_dump_ifaddr_req`, `ip_valid_fib_dump_req`,
`neigh_valid_dump_req`, `fib_valid_dumprule_req`, `ip6addrlbl_valid_dump_req`,
`rtnl_mdb_valid_dump_req`; `nh_valid_dump_req` and the traffic-control dumps
validate in both modes), including `nla_policy` attribute validation, and a
failure (`EINVAL`, `ERANGE`, `ENODEV`, `ENOENT`, `EAFNOSUPPORT`) is the i32
payload of the terminating `NLMSG_DONE`, flagged `NLM_F_MULTI` plus the dump's
answer flags, with `NLM_F_ACK_TLVS`, the Linux `NLMSGERR_ATTR_MSG` text, and
`NLMSGERR_ATTR_OFFS` under `NETLINK_EXT_ACK`. Filtered dumps mark their
entries (and, where Linux sets `cb->answer_flags`, the `NLMSG_DONE`)
`NLM_F_DUMP_FILTERED`. Non-dump `RTM_GETLINK` / `RTM_GETROUTE` run
`rtnl_valid_getlink_req` / `inet_rtm_valid_getroute_req` and answer errors
with `NLMSG_ERROR`; a successful doit's reply precedes its `NLM_F_ACK`.
Non-dump `RTM_GETLINK` resolves one interface by positive ifindex or else
`IFLA_IFNAME`, returning a non-multipart reply, `ENODEV` when the named
interface is absent, or `EINVAL` when neither selector is present.
`RTM_GETSTATS` (`netlink_route::stats`, one device by ifindex or a dump)
answers `RTM_NEWSTATS` with what the `filter_mask` asks for (none: `EINVAL`):
`IFLA_STATS_LINK_64`, and `IFLA_STATS_LINK_XSTATS` / `_XSTATS_SLAVE` of the
device's or its master's kind (`bond`). Offload statistics are not there.
Non-dump `RTM_GETROUTE` runs the output lookup for `RTA_DST` (absent:
0.0.0.0, the loopback route, as `inet_rtm_getroute`), with `RTA_OIF` as the
output device (only its routes count, else on-link there; an unknown index
is `ENODEV`) and `RTA_SRC` as the source, and answers the cloned route as
`rt_fill_info` does: rtm_dst_len 32, `RTM_F_CLONED`, `RTPROT_UNSPEC`,
`RTA_TABLE`, `RTA_DST`, `RTA_OIF`, `RTA_PREFSRC` (unless `RTA_SRC` fixed
the source), `RTA_GATEWAY` or `RTA_VIA`, `RTA_METRICS` with the path MTU if an ICMP error said
one, `RTA_MARK`, `RTA_UID` and `RTA_CACHEINFO`; a local destination is an
`RTN_LOCAL` route through lo in the local table. With `RTM_F_FIB_MATCH` it
answers the matched FIB entry instead. No route is `ENETUNREACH`. For packets
that came in by `RTA_IIF` the user is shown only if the request named one. For IPv6
(`inet6_rtm_getroute`, `ipv6::route::taken_in`) the answer is the route that the
packets take, as `rt6_fill_node` shows it: both lengths 128, `RTA_DST` and
`RTA_SRC` as asked, `RTA_PREFSRC` or, for packets that came in, `RTA_IIF`, and the
gateway of a redirect and the path MTU with `RTM_F_CLONED` where there is one. An
address of this host is an `RTN_LOCAL` route through lo and a group an
`RTN_MULTICAST` one, both in the local table. Without a source, or to a group or a
link-local address, only a route out of `RTA_OIF` will do (`ENETUNREACH`), else one
out of it is preferred. With `RTM_F_FIB_MATCH` a route of either family whose message is
longer than `NLMSG_GOODSIZE` is `EMSGSIZE`. A family other than these returns `EOPNOTSUPP`.
`RTA_PREFSRC` of an IPv6 route has to be an address of this host (`EINVAL`), or of the
device where it is link-local; messages and dumps show it. `ipv6::route::source_in(net,
dst, device, flow)` gives the source of a packet: that which its route prefers, else the
one that `ipv6_dev_get_saddr` chooses (`ip6_route_get_saddr`). A connection, a datagram, an
echo request and an ICMPv6 error of this host have it (`icmpv6_rt_has_prefsrc`). A route
forgets it when the address leaves the host (`rt6_remove_prefsrc`).
IPv6 routes carry `ipv6::route::Route::{protocol, pref}`: an RA's default
route is `RTPROT_RA` at metric 1024 with the RA's router preference
(`rt6_add_dflt_router`), a PIO prefix route `RTPROT_KERNEL` at 256, and an
RTM_NEWROUTE keeps its `rtm_protocol` (`RTPROT_BOOT` when unspecified), its
RTA_PREF (low/high, else medium) and, without RTA_PRIORITY, metric 1024
(`ip6_route_info_create`). Dumps report the protocol, RTA_PREF on every
route and an expiring route's remaining lifetime in RTA_CACHEINFO
(`rt6_fill_node`). Destinations that were redirected or have a learned path
MTU follow as /128 routes with `RTM_F_CLONED`, the target as RTA_GATEWAY and the
metrics of their route in RTA_METRICS, with the path MTU in place of its MTU
(`rt6_nh_dump_exceptions`, `ip6_rt_copy_init`); a strict request gets them
only, and nothing else, when it sets `RTM_F_CLONED`.
Address dumps honor `ifa_family`, and `ifa_index` only under strict checking;
route dumps honor `rtm_family`, and under strict checking `rtm_table` /
`RTA_TABLE`, `RTA_OIF`, `rtm_protocol`, and `rtm_type`; neighbor dumps filter
by `NDA_IFINDEX` / `NDA_MASTER`; qdisc and class dumps by `tcm_ifindex`. A valid
filter with no matching objects returns an empty dump terminated by
`NLMSG_DONE`.

Link dumps include Linux operational-state, physical carrier, qdisc,
queue-length, broadcast, group, and `rtnl_link_stats64` attributes. Their
metadata and counters come from the central interface registry shared with
`/proc/net/dev` and `/sys/class/net/<dev>`; unavailable hardware error fields
remain at their authoritative initial value until a driver reports an event.

Traffic-class dumps report an `mq` root's classes, one a queue;
bridge-family neighbor dumps report bridge and vxlan forwarding
tables; multicast-database dumps report a bridge's snooped and
permanent groups by group and source; address-label dumps report the
namespace's label table, seeded with Linux's defaults. The matching
add/delete requests work. Filters and actions do
not exist yet, so their dumps are empty, terminated by `NLMSG_DONE`.
A dump's datagrams have room for `NLMSG_GOODSIZE`, or for as much as the
reader's last buffer had, and more only for a message that is longer, so
that a reader with a buffer of a page misses nothing.
A namespace's devices are kept together so its
listing looks at no other namespace's, a WireGuard listing ends when
the peer it stopped at was removed, and PF_KEY dumps walk the SAD/SPD
a batch at a time instead of copying the table.
Link dumps merge the legacy IPv4 registry with the canonical driver-backed
registry by interface name, so frame-ring-only drivers appear exactly once.

`NETLINK_GENERIC` publishes the mandatory `nlctrl` control family.
`CTRL_CMD_GETFAMILY` supports name or numeric-ID lookup and dump enumeration
with Linux-compatible family, supported-operation, and multicast-group
attributes; unknown families return `ENOENT`. A request addressed to an
unregistered family ID returns `ENOENT` (`genl_rcv_msg`); a command absent
from the family's operation table, or a dump of a do-only operation, returns
`EOPNOTSUPP` before the family callback runs (`genl_get_cmd`). Multiple
aligned control requests may be batched in one datagram and retain independent
sequence numbers.
Subsystems may register additional generic-netlink families by stable ID and
name, with immutable operation/group descriptors and a request callback.
Duplicate IDs or names are rejected. Family callbacks return attribute streams;
the netlink core owns generic headers, multipart termination, acknowledgements,
and sequence/sender fields. `register_dump_handler(id, command, dumpit)`
runs that command's dumps as `netlink_dump` does: `dumpit(command, attrs,
&mut DumpSkb, &mut NetlinkCallback, context)` once per datagram (`DumpSkb::put(cb,
&reply, check)` refuses a message that does not fit) until a pass adds nothing,
keeping its position in `NetlinkCallback::args`; `check` is
`genl_dump_check_consistent` against `NetlinkCallback::seq` (the family's
generation), marking the message, and then `NLMSG_DONE`, `NLM_F_DUMP_INTR`
when the generation moved between passes; a dumpit error ends the dump in
`NLMSG_DONE` (`dump_done_errno`). `register_dump(id, command, start, dumpit)` adds
`genl_ops.start`, whose error answers the request before there is a dump. A command
that advertises `GENL_CMD_CAP_DUMP` needs a dumpit (`EOPNOTSUPP` without one); the
request callback only gets do-requests. `answer(request, options, context,
endpoint)` is the `Answer` to one request. All families here (MACsec, WireGuard,
ethtool, netdev, `tcp_metrics`, `nlctrl`) and nl80211 list this way.
Generic control errors honor `NETLINK_CAP_ACK` and `NETLINK_EXT_ACK` with the
same capped echo and diagnostic-TLV rules as rtnetlink.

`build_replies_with_endpoint` additionally accepts the sending socket's
`DeferredReplySink`; the bridge retains a weak reference to that exact file,
never resolving a later namespace/port-id occupant. A family's additive
`register_deferred_context_handler` receives a borrowed `DeferredRequest`.
After synchronous validation it may `defer` an owned `Send` ACK future and
return no immediate payloads. Only that successful empty return commits the
job; errors or mixed immediate replies drop it unpolled. Dumps cannot defer.
The job produces one actual terminal result, preserving the original request
and sequence plus CAP_ACK/EXT_ACK/cookie options. The jobs run as tasks on any
CPU but start in the order of their requests, as Linux runs each request in its
sender: a job is first polled after every earlier job was. Following `netlink_ack`,
successful ACKs always cap their request echo; CAP_ACK additionally caps
errors. Retained request bytes are zeroized on retirement/cancellation.
Queuing never reports a
successful ACK. Closing the original socket cancels the waiter and suppresses
its reply; a bound replacement cannot receive it. A sink grants no object
authority: families retain and invoke their actual current admin handle,
interface identity and mode generation throughout native work/publication.
Native autonomous AP emission may capture `AdminHandle::native_emission`
only for a real current Ethernet netdev while administratively UP. Its
`AdminEmissionAuthority::current` invokes the original Admin capability and,
for delegation, the actual StackDaemon and NetIface capabilities, using fixed
operations without virtual interfaces, Registry/IFACES locks or socket
callbacks. Unsupported control-child ancestry refuses. Exact typed-registry
and netdev identity receipts are weak, provider-owned observations, never
grants. Providers retire old receipts before unregister, rebind, namespace
move/release, MAC change, representation change or administrative DOWN;
returning the same namespace/MAC/UP state never revives them. A provider
`Retirement` closes its fence immediately and notifies watched native cleanup
owners only after provider/publication locks are released. Each source may
watch up to64 distinct owners; exhaustion refuses new watches. The additive
`DeferredReplySink::native_source` defaults to refusal for unknown providers.
Native owners also re-invoke cap epochs on a bounded timer because generic
capability revocation supplies no provider wake callback. Such denial must
retire autonomous emission, not only suppress an ACK. Physical non-emitting
flush/disable/remove cleanup uses still-current device authority after the
original administrative/socket guard dies, retaining uncertain DMA until
actual terminal stop. Full arbitrary authority and delivery callbacks run
outside native State locks; a cached successful check is never authority.
`AdminHandle::native_control_emission(child_write_cap, namespace)` captures
the exact already-registered control child under its original administrative
grant. The explicit current child capability must match that registration,
the handle's child scope and its recorded physical-parent capability. A
delegated capture retains and re-invokes the original child Admin/daemon/Write
and parent Admin/daemon/Write grants. A namespace kernel handle retains its
existing Admin and the recorded actual parent/child Write grants; capture
creates no additional administrative capability. Unsupported or nested
ancestry refuses. The returned `AdminEmissionAuthority` uses the same fixed
`current`/`watch` operations and weak exact provider receipts as netdev emission.
The control object has no IFACES entry, fabricated ifindex or UP bit. Its
physical parent's actual Ethernet registration, namespace and original
delegation ownership epoch remain bound, including while that parent is DOWN.
The ordinary `native_emission` constructor keeps its existing UP/netdev rule.

Control capture serializes its fixed invoked-cap/metadata observation with
legacy representation publication in `PUBLISH -> Registry -> IFACES` order.
Creating a same-name legacy entry retires the control registration's prior
native receipt before publication, and removal cannot revive that receipt.
Parent/child typed unregister, parent identity replacement, namespace/MAC
change and DOWN retire the captured observations; wakes run after provider
locks release. A fresh capture requires the original grants to remain current.
The native wireless owner separately retains the exact source socket, WDEV,
role generation, actual START/channel grants and current device/RF policy.
This net proof supplies no source socket, START receipt, packet or RF authority.
Source or administrative loss closes emission while physical non-emitting
cleanup remains owned by the driver's original device authority.
The additive `DeferredReplySink::retain_control_admin` / `control_admin` methods
retain only an explicit current control-child Admin on that exact source; default sinks refuse
retention and return no grant. The real source prunes retired/revoked child
controls. Namespace, names, port ids and WDEV observations never create them;
families still prove the actual registered parent-child relation inside the
authorized creation/delegation operation before retention.
`defer_checked` additionally retains a family's `DeferredAuthority` through
the final ACK edge. Revocation stops polling and converts a would-be success
to `EPERM`, including revocation at the native terminal-result boundary.
`defer_replies_checked` additionally accepts an owned `DeferredReplyFuture`
returning terminal `GenlReply` payloads. The core frames these only after native
completion, using the admitted family/version and original sequence. It rechecks
the exact sink and retained family authority before each payload and after any
reentrant delivery before the next payload/final ACK. Revocation suppresses
remaining payloads and reports `EPERM` to a still-current original socket;
closing that socket suppresses all further output. This is a unicast response
path, with no dump/multipart admission and no success response to queued work.
`DeferredAuthority::delivered()` is an optional terminal publication notice.
It runs only after all successful replies and the requested successful ACK
reach the original sink; a successful no-ACK request runs it after its replies.
Native errors, authority loss, failed delivery, cancellation and drop never
commit that notice. A family's creation guard may therefore keep its exact
serialization lease and remove an unpublished metadata child on failure.
The notice grants no capability and the family still rechecks its own current
source/registration before committing publication.
Drivers retain hardware resources until their own terminal cancellation or
cleanup receipt even if the netlink waiter disappears. Existing synchronous
handlers and context-only builders retain their existing behavior.

Operation flags carry Linux's permission bits verbatim (`GENL_ADMIN_PERM`
0x01, `GENL_UNS_ADMIN_PERM` 0x10, reported in `CTRL_ATTR_OP_FLAGS`). After the
op lookup and before the family callback, `genl_family_rcv_msg`'s check runs:
`GENL_ADMIN_PERM` needs `RequestContext::init_net_admin`
(`netlink_capable(skb, CAP_NET_ADMIN)`), `GENL_UNS_ADMIN_PERM` needs
`RequestContext::net_admin` (`netlink_ns_capable(skb, net->user_ns,
CAP_NET_ADMIN)`), else `EPERM` — unless the request carries a delegated
`admin` handle, in which case the callback runs with
`RequestContext::capable == false` and must confirm the handle covers the
object it changes. The socket bridge computes both verdicts per message as
rtnetlink does: CAP_NET_ADMIN of the socket's opener (recorded at `socket()`)
and of the sender, in the initial user namespace and over the socket's
network namespace respectively.

Families may additionally register a `ContextHandler` receiving
`RequestContext { net_ns_id, admin, init_net_admin, init_sys_admin, net_admin,
capable, portid, ack_cookie }`. `init_sys_admin` is `netlink_capable(skb,
CAP_SYS_ADMIN)`, for families that ask for it themselves, as `nbd` does. `portid` is the sender's port (`info->snd_portid`;
the socket bridge assigns it before dispatch, `netlink_autobind`);
`ack_cookie` is where a doit leaves `nl_set_extack_cookie_u64`'s value,
which the layer appends to the success ACK as `NLMSGERR_ATTR_COOKIE` (with
`NLM_F_ACK_TLVS`) only when the socket enabled `NETLINK_EXT_ACK`.
`admin` is an optional, kernel-held interface-bound `AdminHandle`; the
default reply builder supplies none and no capabilities. The socket bridge
passes only explicitly delegated authority. Family mutations check its
current validity, interface name and namespace before queueing work, and
again when asynchronous work starts. Generic-netlink attributes cannot mint
or substitute capabilities.
`AdminHandle::authorize_interface(name, namespace)` performs this boundary
check through `Cap::invoke`, including the current revocation epoch.

`publish_event` frames a notification only for a registered family/group.
Its installed socket sink filters by `NETLINK_GENERIC`, namespace and
membership, queues at most 256 notifications per socket, and wakes readiness
after releasing the queue lock. This is a bounded, best-effort multicast
path; callers recover lost scan notifications by querying cached results.

`unicast_event(family, net_ns_id, portid, reply)` is `genlmsg_unicast`: the
installed unicast sink queues the message (`nlmsg_pid` 0, no group) on the
`NETLINK_GENERIC` socket of that namespace bound to `portid`; an unknown
family is -ENOENT, no such socket (or a full queue) -ECONNREFUSED.
`netdev_notifier` is Linux's `netdev_chain`: `register_netdevice_notifier` /
`unregister_netdevice_notifier` (and the `_net` per-namespace variants) take a
`&'static NotifierBlock { notifier_call(event, &NetdevNotifierInfo { dev,
old_mtu, upper }), priority }` (`NetdevNotifierInfo::new(dev)` for the plain
info) — highest priority first, -EEXIST twice, -ENOENT when
absent; registration replays NETDEV_REGISTER (+ NETDEV_UP) for every existing
device, rolling back on a failing REGISTER, and unregistration synthesizes
NETDEV_GOING_DOWN / NETDEV_DOWN / NETDEV_UNREGISTER. `call_netdevice_notifiers`
runs the namespace chain, then the global one, until a `NOTIFY_STOP_MASK`
result (`notifier_from_errno` / `notifier_to_errno`). The registry raises
NETDEV_REGISTER (new registration), NETDEV_GOING_DOWN + NETDEV_DOWN /
NETDEV_UP (admin transitions; also before NETDEV_UNREGISTER for an up device
being unregistered), NETDEV_CHANGE (carrier change while up), NETDEV_CHANGEMTU
(with the old MTU; not for an unchanged MTU), NETDEV_CHANGEADDR (every MAC set)
and NETDEV_FEAT_CHANGE (an active-feature change from SFEATURES / FEATURES_SET
/ `set_hw_features` / `set_offloads`). The veto events: NETDEV_PRE_UP before a
down device's `ndo_open`, NETDEV_PRECHANGEMTU before an MTU change and
NETDEV_PRE_CHANGEADDR (`NetdevNotifierInfo::new_addr` = the address being
set) before a MAC set; a notifier's errno is returned by
`try_set_link_state` / `try_set_mtu` / `try_set_mac` and the
`AdminHandle::set_link` / `set_mtu` / `set_mac` paths, and nothing changes.
MTU and MAC changes follow `netif_set_mtu_ext` / `netif_set_mac_address`:
`netif_device_present` (`iface::netif_device_present`) first (-ENODEV), an
unchanged MTU does nothing, an unchanged MAC skips the driver but still
raises NETDEV_CHANGEADDR, and a NETDEV_CHANGEMTU errno puts the old MTU back
and raises NETDEV_CHANGEMTU again with the refused MTU as the old one. Blocks
run with no registry lock held, after the in-tree `packet_notifier` and 8021q
hooks. A namespace move (`AdminHandle::move_to_net_ns` →
`iface::dev_change_net_namespace`, Linux `__dev_change_net_namespace`)
closes a running device (NETDEV_GOING_DOWN / NETDEV_DOWN), raises
NETDEV_UNREGISTER in the old namespace, flushes the unicast / multicast
lists, moves the device and raises NETDEV_REGISTER in the new namespace. The
routes out of it and its IPv6 neighbours are the old namespace's and go;
`lo` cannot move (-EINVAL, `netns_immutable`). A released namespace's
devices go back to the initial namespace without these events (LINUX-GAP:
`default_device_exit_net` moves them with `__dev_change_net_namespace`; the
release runs from `NetNamespace::drop`, whose caller's lock state is not
known, so no driver op or notifier runs there). Not raised:
NETDEV_CHANGENAME (NARF has no rename) and driver rebinds
(`retire_for_rebind`), which keep the registration.

`rtnl` is Linux's `rtnl_mutex`: `rtnl_lock()` returns a `!Send`
`RtnlGuard` (`rtnl_unlock` on drop), with `rtnl_trylock`,
`rtnl_is_locked`, `rtnl_is_held` (`lockdep_rtnl_is_held`) and
`assert_rtnl` (`ASSERT_RTNL`). It masks no interrupts, so driver ops may
wait on hardware under it; a waiter lets the holder go on
(`device_lock::wait_for_holder`), and the holder keeps
`sleep_pumps::block_nested()` for the hold. It is re-entrant for its owner
(the current task, else the CPU), and must not be taken under an
`IrqSafeSpinLock` or from an interrupt handler. The MACsec core
(`macsec::dev::rtnl_lock`) uses it.

`netdev_adj` is Linux's `dev->adj_list`, keyed by `DevUid`:
`netdev_upper_dev_link(dev, upper)` / `netdev_master_upper_dev_link` /
`netdev_upper_dev_unlink` take the two `NetIfaceSnapshot`s and run under
`rtnl_lock`, with `__netdev_upper_dev_link`'s errnos (-EBUSY self or loop,
-EMLINK past `MAX_NEST_DEV` = 8 by `lower_level + upper_level`, -EEXIST for
an upper already reachable, -EEXIST / -EBUSY for a second master) and
NETDEV_PRECHANGEUPPER / NETDEV_CHANGEUPPER carrying `ChangeUpperInfo {
upper_dev, master, linking }` (either refuses a link; the second rolls it
back; unlink notifies both and cannot fail). The master link is first on the
upper list; a repeated insert counts `ref_nr`. Queries by `DevUid`:
`netdev_has_upper_dev` (= `_all_rcu`, the whole upper stack, as Linux's
implementation), `netdev_has_any_upper_dev`, `netdev_has_any_lower_dev`,
`netdev_master_upper_dev_get`, `netdev_upper_devs` / `netdev_lower_devs`
(immediate, list order), `netdev_upper_adjacent`, `netdev_levels`, and the
walkers `netdev_walk_all_upper_dev` / `netdev_walk_all_lower_dev(dev, f)`
(Linux's depth-first loop, which calls `f` again on an intermediate device
when it backtracks; a non-zero return stops). `iface::unregister` drops any
links the NETDEV_UNREGISTER listeners left (Linux WARNs). RTM_NEWLINK
carries IFLA_MASTER, and the link dump's IFLA_MASTER filter follows
`link_master_filtered`. `sysfs_links` names the `upper_*` / `lower_*` (same
network namespace) and `master` links in a device's sysfs directory, and the
hook of `install_sysfs_links_hook` brings both ends up to date on every link,
unlink, rename and move.

`register_release_notifier` / `notify_release(net_ns_id, portid)` model the
`NETLINK_URELEASE` notifier chain: the socket layer calls `notify_release`
when a `NETLINK_GENERIC` socket that holds a port id is released, and every
registered notifier runs outside the registry lock (nl80211 tears down the
connection that socket owned).

`NETLINK_SOCK_DIAG` accepts Linux `SOCK_DIAG_BY_FAMILY` /
`inet_diag_req_v2` dumps for IPv4 and IPv6 TCP and UDP. It filters by the requested
Linux socket-state mask and emits `inet_diag_msg` records from the
transport tables of the namespace, a few at a time as they are read, followed by
`NLMSG_DONE`. `netlink_diag::answer(net_ns_id, request, user)` answers one
request; `UserSockets::udp` gives it the sockets of programs behind a
`UserUdpPlace`, and `UserSockets::tcp` those TCP sockets that the stack does not
know, the ends of connections within the host and listeners that only it reaches,
behind a `UserTcpPlace`. A listener has the number of connections that wait for
accept(2) as its receive queue and its backlog as its send queue. A dump lists the
sockets with `idiag_sport` and `idiag_dport`, where these are not 0, that the
attribute `INET_DIAG_REQ_BYTECODE` picks (`netlink_diag/filter.rs`): the program is
checked first (`inet_diag_bc_audit`, `EINVAL`; a mark needs CAP_NET_ADMIN, else
`EPERM`). A request that is no dump gives one socket, the connection between the
addresses or else the unconnected socket that takes what is sent to the local one,
or `ENOENT`. Aligned requests may be batched, their sequences remain
independent, and `NLM_F_ACK` adds a zero-error acknowledgement after a
successful query that is no dump. Messages without `NLM_F_REQUEST` return `EINVAL`.
An answer has the socket's cookie, and as attributes what shutdown(2) and the FINs
closed, its options (`INET_DIAG_SOCKOPT`), its mark for `CAP_NET_ADMIN`, and of the type
of service, the traffic class and `sk_priority`, the memory, `TCP_INFO` and the name of
the congestion control those that `idiag_ext` asks for: the socket layer says them
(`UserSockets::describe`, `inet_diag_msg_attrs_fill`, `inet_sk_diag_fill`). A connection
without a socket has its mark alone. A dump lists the states in `idiag_states` and no
others; with the bit of `TCP_BOUND_INACTIVE` it lists TCP sockets that are only bound. A
request for one socket with the cookie of another is `ENOENT`, for UDP `ESTALE`.

`INET_DIAG_CGROUP_ID` is the cgroup that the maker of a socket was in, of an
accepted one that of its listener (`DiagTraits::cgroup`, `cgroup_sk_alloc`), and
`INET_DIAG_BC_CGROUP_COND` picks sockets by it.
Errnos follow `sock_diag_rcv_msg` / `inet_diag`: unknown message types and
families `>= AF_MAX` return `EINVAL`; `TCPDIAG_GETSOCK` and `SOCK_DESTROY`
return `EOPNOTSUPP`; address families and transport protocols without a
handler return `ENOENT`.

`NETLINK_NETFILTER` answers a datagram only to a socket whose opener and sender
both hold CAP_NET_ADMIN in the user namespace that owns the socket's network
namespace (`netlink_net_capable` in `nfnetlink_rcv`), listings included. Any
other gets one `EPERM`, for its first message, and nothing in the datagram is
looked at. So root of a user namespace rules its own network namespaces and not
the initial one. Inside the kernel this authority is a `NetfilterAdminHandle`
made for the one request; a launcher can also delegate a revocable one of
limited rights to a socket, which then decides in place of the capabilities.

It accepts conntrack `IPCTNL_MSG_CT_GET` dumps and
emits Linux nfnetlink `IPCTNL_MSG_CT_NEW` records with original/reply tuples,
status, timeout, flow ID and use count from the canonical conntrack table; that
of a TCP connection has `CTA_PROTOINFO_TCP` with the state, window scales and
flags of the tracker. Dumps end
with `NLMSG_DONE`; one datagram may hold several requests and `NLM_F_ACK`
produces a zero-error acknowledgement after a successful query. A query without
`NLM_F_DUMP` names one flow by `CTA_TUPLE_ORIG` or `CTA_TUPLE_REPLY`, in either
direction (`ctnetlink_get_conntrack`): `EINVAL` without one, `EOPNOTSUPP` for a
family other than IPv4 and IPv6, `ENOENT` when no flow has it. A dump lists the IPv4 or the IPv6 flows, of family `NFPROTO_UNSPEC` both,
and of another nothing. A flow of ICMP or ICMPv6 has its identifier, type and
code in place of the ports of TCP and UDP, and one of another protocol neither. A dump ends with `NLMSG_DONE` and has no
acknowledgement behind it (`netlink_dump_start`).

A socket reads one dump at a time: while it does, another is `EBUSY`, and
nothing of it is made. A dump is made as it is read, one datagram when it is
asked for and one again whenever half of the receive buffer is free after a
datagram was read (`netlink_dump`, `netlink_recvmsg`); one asked for when the
buffer is full is `ENOBUFS` and goes on once there is room. A dump that waits keeps its
place in nf_tables, not the ruleset: each message is made from the ruleset of its
moment, the elements of a set from the last key on. A message made from another
generation than the one before it carries `NLM_F_DUMP_INTR`, and so does
`NLMSG_DONE` (`nl_dump_check_consistent`), and a set that is gone ends
the dump with `ENOENT` in `NLMSG_DONE` (`nf_tables_dump_set`). A dump makes no
state for a namespace that has none. Between two messages of a datagram, and between two
of a dump, the sending task has a scheduling point, and a fatal signal ends its
work: a batch is then not applied and not answered (`nfnetlink_rcv_batch`).

nf_tables messages (`net/src/netlink_nft.rs`) change the ruleset in a batch
only: outside one a change, and inside one a `GET`, is `EINVAL`
(`nfnetlink_rcv_msg`, `nfnetlink_rcv_batch`). A delegated handle needs the
ruleset right for a batch and for `NFT_MSG_GETRULE_RESET`, and the read right
for anything else. The messages between `NFNL_MSG_BATCH_BEGIN` and
`NFNL_MSG_BATCH_END` change a private copy of the ruleset, which replaces the
ruleset at the end as one new generation; a batch that changes nothing makes
none. One batch at a time does so in a namespace, and others wait
(`nft_net->commit_mutex`). The copy shares the tables, chains, rules and sets that
no message touches, and at the end only the rules of changed tables are looked
at. Of what a batch replaced, the sender frees the first thousand rules, elements
and the like, and a worker the rest (`nf_tables_trans_destroy_work`). After an
error in any message, or without the end, nothing is changed. A batch without its end (`nft -c`) hears of jumps that go
too far all the same (`NFNL_ABORT_VALIDATE`). The answers are errors, of every
message that has one, and the acknowledgements asked for. An error quotes its
message, or the header of it with `NETLINK_CAP_ACK`. Jumps that go too far
are the error of the message that makes them so and of each behind it that adds
a rule or an element to the same table (`NFT_VALIDATE_DO`). A batch in
which another begins, or a message is cut short, is not answered.
`NFNL_BATCH_GENID` of another generation is `ERESTART`, and a subsystem other
than nf_tables in the batch's header `EOPNOTSUPP`.

Attributes are checked as `nla_parse_deprecated` does with the policies of
`nf_tables_api.c`: a value too short, or a name or user data too long (255 and
256 bytes), is `ERANGE`, an unknown flag `EINVAL`. A rule has at most
`NFT_RULE_MAXEXPRS` (128) expressions. An expression reads only registers that
an expression before it in the rule has stored (`ENODATA`). Tables, chains,
sets and rules have handles, and a chain, set or table is found by handle or
name.

A table or chain is deleted with what it contains, or under `NLM_F_NONREC` only
when empty (`EBUSY`); a chain that something jumps to or a set that a rule
looks into is `EBUSY`. `NFT_MSG_DESTROY*` passes over a table, chain, rule, set
or element that is not there; it is `ENOENT` where the table of a chain, rule or
set, or the set of an element, is missing.
`NFT_MSG_DELTABLE` of family `NFPROTO_UNSPEC` or without a name deletes every
table it matches (`nft_flush`), and `NFT_MSG_DELRULE` without a handle every
rule of the chain, or without a chain every rule of the table. Creating a
table, chain or set that already exists returns `EEXIST` under `NLM_F_EXCL`,
`EOPNOTSUPP` under `NLM_F_REPLACE`, and otherwise is an update
(`nf_tables_newtable` / `nf_tables_newchain`). Tables are of the families `ip`,
`ip6` and `inet`; packets of both versions of IP meet the chains of the last. A
new table of a family without hooks here (`arp`, `bridge`, `netdev`) is
`EOPNOTSUPP` (`nft_supported_family`).

An IPv6 packet meets the same five hooks as an IPv4 one: PRE_ROUTING before the
routing decision and LOCAL_IN before its protocol, FORWARD and POST_ROUTING with
the hop limit it leaves with, LOCAL_OUT and POST_ROUTING before IPsec and before
it is cut into fragments. That holds for TCP, UDP, ICMPv6 and neighbour
discovery and for a packet that IPsec made or unwrapped. The output hooks come
before the neighbour is looked up: nobody is asked for the address of a packet
that a rule drops, and one that waits for a neighbour has passed them, as has a
packet in transit that waits for its next hop: the answer sends it, whole or in
fragments, without asking them again. ICMP and
ICMPv6 errors that this host sends meet them like any packet of its own.

A UDP datagram, or an ICMPv6 message of a raw socket, that the socket layer
hands to a socket of the same host meets the hooks of `lo`, out and in, in both
versions of IP. The copy of a broadcast or multicast datagram that comes back to
this host meets those of the device that it is sent on. The datagram itself
passes LOCAL_OUT again when it is sent, so a rule there counts it twice; Linux
makes the copy behind LOCAL_OUT. A UDP, ICMP or raw send that a rule drops on
its way out is `EPERM` (`nf_hook_slow`); one that is dropped on its way in is
not reported.

A TCP connection of a host to itself (127.0.0.0/8, `::1`, an IPv6 address of its
own, an IPv4 one that a socket listens on) joins two sockets without segments. The hooks of `lo`
see its handshake (`loopback_handshake_passes`): the SYN and the SYN-ACK, or the
reset where nothing listens on 127.0.0.0/8 or an IPv6 address of the host, each
out and in. When one of them is dropped, nobody hears the SYN: it is sent again
as any unanswered SYN is, to the hooks only, and the connect is `ETIMEDOUT`, or
`EINPROGRESS` first in a socket that does not block. The rules so decide once for the connection. What Linux does for
each segment does not happen: no rule counts or limits the ACK, data and FIN of
such a connection, a rule added later does not stop it, one taken away later does
not complete a connect that is already waiting, and connection tracking forgets
it after the time for `SYN_RECV`.

Fragments meet the hooks one by one, and where IPv6
connections are tracked as the datagram they make up (`ipv6_defrag`), unless they
are forwarded.

A chain with `NFTA_CHAIN_HOOK` is a base chain: it runs at the hook number,
in the priority order and with the `NFTA_CHAIN_POLICY` it was created with
(`nft_chain_parse_hook`; a missing number or priority or a type other than
`filter` is `ENOENT`, an unknown hook, a device or chain counters `EOPNOTSUPP`).
A chain without a hook never runs by itself, whatever its name, and a policy on
it is `EOPNOTSUPP`. An update changes the policy, or, by handle, the name. Of the
base chains of a hook all must accept a packet; of one priority the newest runs
first, and there are at most 1024 (`E2BIG`, `nf_hook_entries_grow`). They run
before or after connection tracking (-200) and address translation (-100 at
PRE_ROUTING, 100 at POST_ROUTING) as their priority says, and see the packet as
it is there; at PRE_ROUTING and LOCAL_OUT one below -200 sees every packet as
`ct state invalid`, but for those that come in from `lo`, which have their flow
from the way out. IPv6 fragments are put together, where that is done, before
PRE_ROUTING, not at -400. `NFT_MSG_NEWRULE` needs
`NLM_F_CREATE`, or `NLM_F_REPLACE` with a rule handle, and puts the rule last
with `NLM_F_APPEND` and first without, or next to `NFTA_RULE_POSITION` or
`NFTA_RULE_POSITION_ID`. A jump goes to an existing (`ENOENT`) regular
(`EOPNOTSUPP`) chain. The jumps from a base chain go through at most 16 chains,
itself included (`NFT_JUMP_STACK_SIZE`); a rule or element that makes them go
further, or back into a chain, is `EMLINK` (`nft_chain_validate`).

Jumps can also multiply the work for a packet: 16 chains with two jumps each to
the next have 31 rules, of which a packet meets some 65000. Linux takes such a
ruleset; NARF refuses it with `EMLINK`, in every namespace. At the end of a
batch the most that a packet can cost at each hook is computed in one pass that
looks at each chain and map once. A rule costs one and one for each expression,
a look-up as much more as it takes steps in its set; a chain costs its rules and
what each jumps to, of a verdict map the costliest element, and of a `goto` the
costlier way. What is above meeting every rule in reach once may be 131072 at
most, about a millisecond. A list without repeated jumps has nothing above that
and loads at any length; the rulesets of Docker, firewalld and kube-proxy repeat
only chains of a rule or two, once for each service and endpoint, which fits some
26000 times for a rule that marks a packet. There is no sysctl for the bound.

Tables, chains, rules, sets and elements are charged to the memory cgroup of
the task that makes them (`GFP_KERNEL_ACCOUNT`), and the bytes go back to it
with the object, at the latest with the network namespace. Where a
`memory.max` refuses a charge, `ENOMEM` for the batch's header is the only
answer and nothing is changed (`nfnetlink_rcv_batch`).

A rule is a list of expressions that work on 64 bytes of registers
(`net/src/nft_expr.rs`): `immediate`, `payload` loads from the network and
transport headers, `meta` (`length`, `protocol`, `iif`, `oif`, `iifname`,
`oifname`, `nfproto`, `l4proto`), `ct state`, `bitwise` masks, `byteorder`,
`cmp`, `range`, `lookup`, `counter`, `limit` and verdicts. Another expression
that Linux has, or another key or operator, is refused with `EOPNOTSUPP`, an
unknown name with `ENOENT`. An expression that reads what a packet has not,
like the ports of a later fragment, does not match. A listing gives a rule's
expressions, user data and counts back as they are; `NFT_MSG_GETRULE_RESET`
sets the counts to zero.

A set has keys of 1 to 64 bytes and may be anonymous, constant, a map or a
verdict map, and hold ranges, each as the element where it begins and the one
where it ends (`NFT_SET_ELEM_INTERVAL_END`). An element that is there already
is an error only under `NLM_F_EXCL` or with other data (`EEXIST`); one that is
not there cannot be deleted (`ENOENT`). Beginnings and ends go in one by one
(`__nft_rbtree_insert`): it is `EEXIST` to begin a range within another, to end
one behind or before the end of another, and to give a range again with another
end. In an anonymous set a range may begin where the one before it has not been
ended, which ends it there. The end that only says that nothing begins at zero is
never an error. A set given again may have another size (`NFTA_SET_DESC_SIZE`)
and policy, but no other keys, data or flags (`EEXIST`); more elements than its
size are `ENFILE`. An anonymous set gets the first
free name of its pattern, belongs to one rule (`EBUSY`) and goes with it; a
batch that leaves one without a rule is `EINVAL`. A constant or anonymous set in
use changes no more (`EBUSY`). Timeouts, sets that rules add to, objects,
expressions of elements and ranges of concatenated keys are `EOPNOTSUPP`, and so
are flowtables, stateful objects, tables with flags, chain counters and chains
bound to a rule.

A committed batch tells the members of `NFNLGRP_NFTABLES` in its namespace of
each table, chain, rule, set and element that it made or deleted, in the order of
its messages, and then of the new generation (`nf_tables_commit`; `nft monitor`).
A table that is deleted goes from the inside out: its rules, each with its
anonymous sets, its named sets, its chains and the table. An event is a
`NFT_MSG_NEW*` or `NFT_MSG_DEL*` message with the port and the sequence number of
the sender's message, zero for an element. A message with `NLM_F_ECHO` has its
events sent to the sender too, before the acknowledgements. `NFTA_CHAIN_USE` and
`NFTA_TABLE_USE` are those of the moment of the message, not of the batch's end,
and so is `NFTA_RULE_POSITION`, which Linux takes from the committed chain.
Events share a datagram up to 3776 bytes (`nft_commit_notify`); of one batch 4
MiB are kept, and `ENOBUFS` tells the listeners when there were more. The groups
of conntrack can be joined, and nothing is sent to them yet.

`NFT_MSG_GETGEN` returns the namespace's nonzero ruleset generation as
`NFTA_GEN_ID` in a single `NFT_MSG_NEWGEN` reply, with the thread id and the name
of the task that asks (`NFTA_GEN_PROC_PID`, `NFTA_GEN_PROC_NAME`). All records
carry the low 16 bits of the generation they show in `nfgenmsg.res_id`.
Conntrack mutations return `EOPNOTSUPP` and unknown nfnetlink subsystems
`EINVAL`.

Flows are tracked only in a namespace where a rule reads `ct state` or a
masquerade rule exists (`nf_ct_netns_get`); otherwise the conntrack hooks leave
the packet alone. For IPv6 a rule in a table of family `ip6` or `inet` has to
read it. A flow gets its entry when its first packet has passed
LOCAL_IN or POST_ROUTING, and only a packet that may begin one does: a TCP SYN,
or while `nf_conntrack_tcp_loose` is set a bare ACK, an ICMP or ICMPv6 request,
any other protocol. Multicast listener, neighbour and multicast router discovery
have no flow and are `untracked` (`nf_conntrack_icmpv6_error`). A TCP segment is held against the connection's windows
(`conntrack::tcp`, `tcp_in_window`: sequence numbers, acknowledgements with SACK
blocks, scaled windows) and moves it through `tcp_conntracks`. One that is out of
the window, or has no place in the connection's state, is of no flow: it changes
nothing and does not keep the connection alive. A SYN in a connection, a SYN/ACK
or ACK in answer to it, and old data sent again pass as the connection's but do
not keep it alive either (`TCP_CONNTRACK_IGNORE`), and what answers them brings
the tracker back in step. A RST ends the connection where the peer expects the
next segment; elsewhere in the window it stays, for a challenge ACK (RFC 5961),
but no longer than `nf_conntrack_tcp_timeout_close` unless one comes. A SYN after
the connection ended begins a new flow in its place. A connection that was open
while nothing needed tracking goes on, by windows that its next segments tell
(`nf_ct_tcp_fixup`): a flow notes how often rules began to need it
(`Filter::conntrack_starts`, `Nat::starts`).
`nf_conntrack_tcp_be_liberal` lets segments out of the window be the
connection's, as they are in a connection that was picked up in the middle until
its windows are known; `nf_conntrack_tcp_ignore_invalid_rst` does so for a RST
below what the peer acknowledged. `nf_conntrack_tcp_max_retrans` ACKs in a row
or a closed window, and data without an acknowledgement, shorten the timeout to
`nf_conntrack_tcp_timeout_max_retrans` and `_unacknowledged`.
Where IPv4 flows are tracked, received IPv4 fragments are reassembled first, at
PRE_ROUTING priority -400 (`nf_defrag_ipv4`), and so are those a raw socket
sends without `IP_NODEFRAG`: chains from there on see the datagram. The received
fragments meet only chains of a lower priority one by one, a raw socket's none.
A packet is tracked once, at PRE_ROUTING or LOCAL_OUT priority -200, and carries
its flow (`PktCtx::ct`, or `ct6` for IPv6, a `conntrack::CtRef`, Linux's
`skb->_nfct`) through every later hook point and through loopback, where it is not
tracked again. `ct state`
is `established` for every packet of a flow whose responder answered and for
every answer, `related` for an ICMP error, or a Redirect from the link, to the
sender of the packet of a known flow that it quotes (`nf_conntrack_inet_error`,
`nf_conntrack_icmpv6_redirect`), `new` for any other packet of a
flow, and `invalid` for a packet that carries none: in chains before tracking
unless it comes from loopback,
where it may begin no flow, and where its transport header is no good
(`tcp_error`, `udp_error`, `nf_conntrack_icmpv4_error`,
`nf_conntrack_icmpv6_error`), which on the way in includes a wrong checksum unless
`nf_conntrack_checksum` is 0. The checksum of an IPv4 packet summed up here is not
summed up again. Address translation leaves packets without a flow
alone, and translates back only answers in the flow. The mapping is the flow's
reply tuple, so a port or ICMP identifier is taken as long as the flow lasts and
towards its peer alone (`get_unique_tuple`). Flows of one sender leave from one
port where they can (`find_appropriate_src`), and when free ones are hard to find
that of a connection that is over will do (`nf_nat_used_tuple_harder`). A
masqueraded flow ends with the first packet that leaves by another device
(`nf_nat_oif_changed`). An ICMP error about a translated flow is translated with
the packet it quotes, and a redirect is dropped (`nf_nat_icmp_reply_translation`).
The errors that this host sends about packets it forwards pass LOCAL_OUT and
POST_ROUTING as packets of the same flow (`nf_ct_attach`), but for redirects about
a translated one, which it does not send. Where a masquerade rule exists, a flow
that none translates keeps its address but not its port if the answers could be
taken for those of another flow (`nf_nat_alloc_null_binding`). A UDP flow is a
stream, with the longer timeout and assured, once it goes on two seconds after it
began and an answer was seen. A protocol without a tracker of its own, SCTP and
GRE included, has the generic timeout. Expired entries are not found,
and each insertion looks at eight entries and drops the expired ones. A
namespace tracks at most `nf_conntrack_max` flows, IPv4 and IPv6 together, at boot
sized by RAM as in `nf_conntrack_init_start`. That is `narf_lib::sysctl::conntrack::MAX`, one for
all namespaces; the timeouts of each protocol and TCP state (`tcp_conntracks`)
and the switches are the `Tunables` of `conntrack::of` that namespace, and end
with it.
When it is full the longest-idle entry of eight that may go makes room, then one of
eight of the other version, and with none the packet is dropped where it is tracked, ahead of the filters
(`early_drop`, `__nf_conntrack_alloc`). Assured flows do not go unless their TCP
connection is ending (`tcp_can_early_drop`). Packets that begin one flow at once
share it, from whichever side, but for TCP, ICMP and ICMPv6, where the first to pass the
filters begins it and the others are dropped. One that was translated in another
way than the first has an entry of its own by its reply alone, for a second or
until the answer (`nf_ct_resolve_clash`).
`/proc/net/nf_conntrack` lists the flows as `ct_seq_show` does.
`original_dst::original_dst` and `original_dst6` find the flow that a socket is an
end of by its two names, and give the destination of its first packet, for
`SO_ORIGINAL_DST`.

Every packet context and `NETLINK_NETFILTER` query carries an immutable
network-namespace id (zero is the initial namespace). Rulesets, conntrack
entries, and NAT mappings are stored independently for each id. Mutable
operations require a `NetfilterAdminHandle` with the exact namespace id and
explicit read/ruleset/conntrack/NAT operation rights: one that holds a live
`Cap<NetfilterAdminCap, Invoke>`, or one made for a single request after the
CAP_NET_ADMIN check above. Namespace membership and uid are not authority.

Physical interfaces carry one owning network-namespace id. Moving an
interface requires its live interface-bound `AdminHandle`; afterward namespace
filtered lookup hides it from the source namespace and ingress packets inherit
the destination namespace before AF_PACKET delivery and PRE_ROUTING. IPv4 FIB
entries are keyed by namespace as well as destination/interface/table, so
longest-prefix lookup cannot select another namespace's route.
TCP connection/listener keys and UDP bind/delivery tables include the network
namespace id; identical endpoint tuples may coexist across namespaces and
accepted TCP children inherit their listener's namespace. IPv4 next-hop mappings
belong to the output device in its namespace. Among routes to the same prefix
in the main table, the lower metric wins. A bound output interface limits the
lookup to that device, including for `ip route get fibmatch ... oif DEV`.
For an unbound IPv4 TCP listener or a closed-port reset, the arrival device
breaks a tie between routes with the same prefix length and metric. The
accepted connection uses the selected device for its replies.
ICMP echo and raw delivery, plus ICMP-originated TCP/UDP errors, are
restricted to the receiving namespace. TCP, UDP, and ICMP output resolves only namespace-owned
interfaces and routes and traverses that namespace's `LOCAL_OUT` and
`POST_ROUTING` netfilter hooks.
`icmp_sock::raw::send` transmits the supplied ICMP or UDP bytes through IPv4 output,
using the socket's namespace, bound source, output interface and PMTU mode.
`icmp_sock::raw::Protocol::install_rx_hook` registers the protocol's socket
fanout. It receives the complete reassembled IPv4 datagram after LOCAL_IN
and before the normal ICMP or UDP handler.

ICMP echo-reply demultiplexing indexes each live socket by
`(network-namespace id, echo identifier)` in cache-line-isolated shards. RX
holds a registry shard only to obtain its socket reference, then modifies that
socket's pending-reply queue and readiness state under its own lock; it never
holds a registry lock while waking a waiter. This permits unrelated echo flows
to complete concurrently on distinct RX CPUs while retaining namespace-safe
lookup when a flow moves between NIC queues.
`icmp_sock::ping_group_range(ns)` is the namespace's `net.ipv4.ping_group_range`,
nobody (`1 0`) by default. `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)` and
`socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)` are
`EACCES` unless the caller's effective or a supplementary group is in it,
whatever its capabilities (`ping_init_sock`). The 0644 file shows and takes ids
of the caller's user namespace: one that has no group there is `EINVAL`, and an
upper bound below the lower one means nobody (`ipv4_ping_group_range`).
`ping_table` has the identifiers, which the sockets of both families have from one
space in each namespace. `get_port` gives a socket the one that it asks for, which
others may have if all of them set `SO_REUSEADDR`, or one that nobody has;
`lookup` finds the socket for a reply by its family, the address and the device that
it came to, the last one first (`ping_lookup`), and `unhash` takes the identifier back.
`IcmpEchoSocket::set_filter` is the socket filter: it sees the ICMP message.
`icmp_sock::icmp_echo_open()` / `icmp_echo_open_in(ns)` return `None` when
every identifier of the namespace is held (`ping_get_port`); identifier 0 is
never given out. The socket ABI reports that as `EADDRINUSE` from bind(2) and
`EAGAIN` from the automatic bind of connect(2) and the send calls. An echo
socket keeps no record of its requests: any Echo Reply that carries its
identifier is queued with the address that sent it, charged to the socket's
receive buffer (`IcmpEchoSocket::set_rcvbuf`, from `SO_RCVBUF`), and dropped
when the queued replies have reached that size (`sock_queue_rcv_skb`).
`icmp_echo_poll_reply(sock, seq)` takes one reply's payload;
`icmp_echo_recv_reply` / `_meta` return its sequence number, source and
payload.
`icmp_sock::icmp_echo_send_with(.., EchoSendOpts { src, oif })` is
`ping_v4_sendmsg`'s routing: with an `oif` (SO_BINDTODEVICE, else
IP_UNICAST_IF) only that device's routes count and its neighbour table
resolves the next hop (`tcp_stack::neigh_output_on`), and a bound address
is the source; `ttl`, `route_by.tos` and `ip_options` are what the header has,
`onlink` leaves out routes with a gateway (`SO_DONTROUTE`). `on_icmp_rx_meta` records each Echo Reply's TTL, TOS,
arrival device and destination (`EchoRxMeta`), which
`icmp_echo_recv_reply_meta` returns for `ip_cmsg_recv` (IP_TTL, IP_TOS,
IP_PKTINFO).
Received packets with a loopback address are martians unless they arrived on
the namespace's `lo`: IPv4 input drops a 127.0.0.0/8 source or destination
after PRE_ROUTING, before the delivery-or-forward decision
(`ip_route_input_slow`; `conf/<dev>/route_localnet` admits them), IPv6 input a
`::1` source or destination and, on any device, a v4-mapped source
(`ip6_rcv_core`). The same places drop a source that no other host can have:
for IPv4 a group, the limited broadcast, an address of the namespace's own
(`fib_validate_source`, whatever `rp_filter` is; `conf/<dev>/accept_local`
admits it) and 0.0.0.0, except to the limited broadcast, to 224.0.0.0/24 and
for IGMP, and drop the destination 0.0.0.0 from any other source; for IPv6 a group, and a destination group of scope 0 or, away from
`lo`, 1. Packet taps still see them. IPv4 drops, `rp_filter`'s among them, are
counted in `ip_local::MARTIAN_SOURCES` and `MARTIAN_DESTINATIONS` and, with
`conf/<dev>/log_martians`, logged under `net_ratelimit`, except for groups.
`iface::is_local_addr_in(ns, ip)` reports whether `ip` is one of the
namespace's addresses (or in 127.0.0.0/8); `iface::is_broadcast_in(ns, ip)`
reports the limited broadcast or a local subnet's `prefix | ~mask` for
prefixes shorter than /31 (Linux `RTCF_BROADCAST`). `udp_sock` sends refuse a
payload over `UDP_MAX_PAYLOAD` (65507) regardless of `SO_SNDBUF`, require
`SO_BROADCAST` for exactly those broadcast destinations, drop an arriving
datagram when the receive queue is full, and drop received datagrams whose
length field is shorter than the header or longer than the segment.
A packet for this host of a protocol that has neither a receiver here nor a raw socket is
answered with Protocol Unreachable (`ip_unknown`, `ip_protocol_deliver_rcu`), or over IPv6
with a Parameter Problem, and counted (`InUnknownProtos`).

The options of an IPv4 packet that comes in are looked at before anything else is done with
it (`ip_options`, `__ip_options_compile`): each has to be as long as it says and to have room
where its pointer leads. The host writes its address into a record of the route, and the time
into timestamps, and counts itself where a timestamp has no room; a router writes the address
by which the packet leaves. What is wrong is told to the sender with the place of the byte.
ICMP answers and errors carry the options of the packet that they are about, as
`__ip_options_echo` makes them: the source route turned around, the record and the timestamps
with this host, and the label of CIPSO. A packet to be passed on with a Router Alert goes to
the raw sockets of its protocol that ask for it instead (`raw::on_alert`), whole.

A wrong source route is answered with a Parameter Problem too, and one is taken (`ip_srr`)
only if `accept_source_route` is set in `net.ipv4.conf.all` and for the device. It is
followed as by `ip_options_rcv_srr`: from one address of this host to the next, and on to
the first that is of another, where forwarding is on, with the address of this host in its
place. A strict one takes no gateway (Source Route Failed) and does not pass through a host
that it does not name. `ip_input_rules::takes` drops with `drop_unicast_in_l2_multicast` a
packet that came for a single host in a frame for many. No packet in such a frame is
passed on (PACKET_HOST in `ip_forward`). With `bc_forwarding` for all and
the device a packet to all hosts of a subnet of this host goes to that subnet. Packets that
come in by a device with `disable_policy`, and those that leave by one with `disable_xfrm`,
meet no IPsec policy but that of their socket; `lo` has both set. A better first hop is told
(`ip_forward::maybe_send_redirect`) to a sender that no gateway leads to; without
`shared_media` only if it is in a subnet of the device with that hop.
A Redirect that comes in (`route::redirect`, `__ip_do_redirect`) changes the first hop of
its destination alone, for five minutes or until the route goes: it has to come from the
gateway that the packets go by, be about a datagram that a UDP socket has sent or a segment
of a connection with a number that is still about (or about ICMP), name a host that is no
address of this one, no broadcast and no group, and that has answered ARP (if not, it is
asked, and the next Redirect counts). `accept_redirects` has to be set for all or for the
device, on a device that forwards for both. Without `shared_media` both gateways have to be
in one subnet of the device, and with `secure_redirects` the new one has to be the gateway
of a route there. A namespace remembers 5120 destinations, the newest ones.
`/proc/sys/net/ipv4/conf/{all,default,<dev>}` has a file for each of the 33 settings of
Linux v7.4 with its default and bounds (`sysctl::ipv4_conf::Key`), those without an
effect here too. An RTM_NEWLINK message has IFLA_STATS beside IFLA_STATS64; with
RTEXT_FILTER_NAME_ONLY a dump has the names of the devices alone.
ARP input (`tcp_stack::handle_arp_on_in`) follows `arp_process`; what
`net.ipv4.conf.{all,<dev>}` says is in `arp_rules`. `arp_ignore` (the larger value:
1 for addresses of the device only, 2 to senders in their subnet only, 3 not for those
of the host's scope, 8 never) and `arp_filter` (only by the device that leads back to
the sender) leave a request without an answer and without a neighbour. `arp_accept`
makes neighbours of announcements and unsolicited replies (2: in a subnet of the
device), `drop_gratuitous_arp` drops the announcements. A device that forwards answers
with `proxy_arp` for what another device leads to, unless `medium_id` says that both are
on one medium, and with `proxy_arp_pvlan` for what is on its own link. The answer to a
request that was sent to this host alone goes out at once, any other after a random time
below 800 ms (`arp_proxy`, `proxy_delay` of `arp_tbl`; not more than 65 wait on a device).
A request that `rp_filter` or a check for impossible addresses would not let in as a
packet from the sender to the target gets no answer and makes no neighbour. A request of
this host has the source of the packet that waits for it if that is an address of this
host, with `arp_announce` 1 only if one subnet of the device has it and the target, with
2 (or without such a source) the best address of the device. A device without carrier
forgets its neighbours if `arp_evict_nocarrier` is set for all and for it, but for those
entered with NUD_PERMANENT or NUD_NOARP, which no ARP message changes and which are never
collected; one that is down or has another hardware address forgets all. With `arp_notify`
a device that comes up, or has another hardware address, announces its addresses.
With the defaults, a request for a multicast or
(without `route_localnet`) loopback target is dropped; a request for any
address local to the namespace is answered from the device it arrived on, with that device's MAC
(so two NICs on one subnet each answer for both addresses, as Linux does);
an RFC 2131 DAD probe (sender 0.0.0.0) for a local address is answered the
same way and teaches no neighbour. With the default `arp_accept=0`, an
overheard request for another host and an unsolicited reply can update
an existing entry only. A request for a local address can create a STALE
neighbour. Only a unicast reply to the receiving MAC confirms REACHABLE.
Competing replies retain the first address during the one-second locktime.
A gratuitous announcement can replace an existing mapping immediately.
First use of a STALE mapping enters DELAY and returns its MAC. After five
seconds the neighbour timer starts three unicast probes; a directed reply
confirms the mapping. Packet taps can observe frames for other devices.
No IPv4 output path waits for ARP (Linux `neigh_output` /
`__neigh_event_send`). `tcp_stack::neigh_output_in(ns, nexthop, len, cont)`
runs the send continuation `cont` with the MAC at once on a cache hit; on a
miss it queues `cont` on the neighbour (`arp_cache::queue_pending`, at most
`arp_cache::UNRES_QLEN_BYTES` = 212992 bytes per neighbour, each frame
charged with its `skb->truesize` share, oldest dropped first and never run)
and starts resolution. At most `arp_cache::GC_THRESH3` = 1024 neighbours hold
a queue at once, machine-wide: one more ends the resolution of the neighbour
that has waited longest and drops its queue, and `queue_pending` returns that
neighbour to its caller. A new send after FAILED starts a
fresh probe cycle, shared by subsequent sends on the same device.
An ARP reply runs the queued continuations with the MAC
(`neigh_resolved`); the neighbour timer `neigh_tick` (in the net timer pump)
retransmits the request every `RETRANS_TIME` and, once the probes are spent,
marks the neighbour FAILED and runs them with `None` (`arp_error_report`).
`neigh_start_on` starts resolution on the chosen device for paths with their
own queue. Forwarding, locally generated ICMP errors and named-device IPv4
sends keep the chosen interface through neighbour lookup and queuing
(`neigh_output_on`).
TCP (a TCB starts with an all-zero `remote_mac` and its `nexthop`;
`emit_tcb_frame` queues while unresolved, and a failure reaches the socket as
an ICMP host unreachable — EHOSTUNREACH in SYN-SENT), forwarding, ICMP
errors, ICMP echo requests and replies, and `ipv4::ipv4_send` all go through
it; the former blocking `arp_resolve_in` / `arp::resolve_blocking` are gone,
and `udp_sock::udp_send_from` no longer takes an ARP timeout.
An IPv4 active open (`tcp::core::connect_start_in`) takes the socket's
binding in `ConnectOptions { local_addr, local_port, oif }`, as
`tcp_v4_connect` does: a bound address is the source, a bound port is kept
(`inet_hash_connect`; a taken 4-tuple is `EADDRNOTAVAIL`), and with `oif`
(SO_BINDTODEVICE) the route and next hop are that device's and every
segment of the connection (`Tcb::oif`) leaves through it, resolving on its
neighbour table (`tcp_stack::neigh_output_on`). An unknown device is
`ENODEV`. An IPv6 active open (`connect6_start_in`) takes the same with
`local_addr6`; its routes are those of `ipv6::route::find_on_in(ns, dst,
device, flow)`, and without one it is `ENETUNREACH`, also for an unknown device and
for a link-local peer without `oif`. `listen_on_in(ns, addr, port, backlog, oif)` and
`listen6_on_in(ns, addr, port, backlog, oif)` publish an IPv4 or IPv6 listener
with a device binding: only segments that arrive on that device
(`handle_segment_on`, `handle_segment6_on`: `dif`) match it, and of two on one
address the bound one takes them. Passive opens inherit that binding and are
answered by the routes of that device only. `listen_inet6_in(ns, addr, port,
backlog, oif, v6only)` publishes the listener of an AF_INET6 socket that may
take IPv4 as well: on `::` without `v6only` (`IPV6_V6ONLY`) it takes IPv4
connections too, and on a v4-mapped address only those. Its IPv4 connections,
and the one `connect_start_in` opens with `ConnectOptions::inet6`, are AF_INET6
sockets over IPv4 (`Tcb::v4_mapped`, `Tcb::is_inet6`): `endpoints6`,
`snapshot6_in` and `sock_diag` give their addresses v4-mapped, and `endpoints`
still gives the IPv4 ones. An IPv6 connection from a link-local
peer to an unbound listener is bound to the device its SYN arrived on.

Which listener takes a SYN is for `tcp::listeners` and `reuseport::lookup`, which
UDP sockets go by too (`udp4_lib_lookup2`). Those on the address go before those
on any. Of these the highest score wins, and of equal ones the first in the hash
chain: a point each for being bound to the device, for AF_INET over IPv4, and for
a `SO_INCOMING_CPU` that is this CPU (`compute_score`). `reuseport::next_place`
gives a new socket the head of the chain, and an AF_INET6 one with `SO_REUSEPORT`
the tail. A socket with `SO_REUSEPORT` is in a `reuseport::Group` with those of
its family, `v6only` setting, address, device and uid, and the first group that
the lookup comes to takes the packet, unless one of its sockets is connected.
Within a group the program decides (`Group::set_program`), which gets the packet
from behind the header of TCP or UDP on, and answers with the number of the
socket. Without one, or for a number that no socket has, a keyed hash of both ends
does, among the sockets of this CPU first if any has `SO_INCOMING_CPU`
(`reuseport_select_sock`). While a group has a program, `reuseport::received` keeps the
link, IP and transport headers of the packet that a CPU runs the protocol handlers for,
so that the program reads the packet as it was received (`run_bpf_filter`), without a link
header from a device of the type `ARPHRD_NONE`; one that a
socket of this host sent has headers made from its addresses. The `SO_INCOMING_CPU` of a connection is the CPU of its
last segment (`tcp::core::incoming_cpu`, `sk_incoming_cpu_update`). The listener owns the connection from its SYN until it
is accepted. Connections are told apart by
addresses, ports and bound device, so the same four on two devices are two
connections. `set_bound_device(id, oif)` changes the binding of a listener or a
connection; a connection takes a new route and next hop with it.
`bound_device(id)` reads it, and `inet_diag` reports it as `idiag_if`.
Passive-open children are bounded and owned until accepted. A listener's SYN
queue (SYN-RECEIVED children, those that wait for data among them) and
accept queue are each full with more entries than its `listen(2)` backlog, which
a later `listen(2)` changes (`set_backlog`). The connections from within the host,
which have no segments, count in both with the others (`tcp::backlog`): the socket
layer keeps their number in the `WithinHost` that `backlog::share(id, within)` gives
to the listener. A SYN that finds the SYN queue full
is answered with a SYN cookie (below), one that finds the accept queue full is
dropped. Without SYN cookies the last quarter of `net.ipv4.tcp_max_syn_backlog`
is only for peers a connection was open to in the last hour (`tcp_conn_request`,
`tcp_peer_is_proven`). A handshake that completes while
the accept queue is full leaves the child SYN-RECEIVED for the peer's next ACK,
or resets it with `net.ipv4.tcp_abort_on_overflow`.
`TCP_DEFER_ACCEPT` (`tcp::defer`) is kept as a number of timeouts of the SYN-ACK
(`secs_to_retrans`) and reads as the seconds that these take. Until as many have
passed, an answer to the SYN-ACK without data or a FIN is counted
(`TCPDeferAcceptDrop`) and dropped: the child stays SYN-RECEIVED in the SYN queue,
and its timer sends nothing. The last timeout sends the SYN-ACK once more, and the
answer to that completes the handshake (`tcp_check_req`, `syn_ack_recalc`). A
connection that a SYN cookie opens has no place in the SYN queue and is not held
back, and one that `accept` returns does not have the option. A connecting socket
with the option leaves the last ACK of its handshake to its first data, for
200 ms at most. Connections within the host wait in the same way, in the socket
layer (`socket/accept_queue.rs`).
Dead accept-queue ids are pruned by `accept`/`listen_has_pending`. Removing a
listener (close, shutdown, disconnect) resets and reaps the connections in its
accept queue and drops the half-open ones without a segment
(`inet_csk_listen_stop`), while accepted connections are untouched. With
`net.ipv4.tcp_migrate_req` another listener of its `SO_REUSEPORT` group takes the
children over (`tcp::migrate`), those that wait for `accept` in their order.
`tcp::core::snapshot_in`, `snapshot6_in` and `connections_from` give the rows of
`/proc/net/tcp`, `tcp6` and `sock_diag` (`tcp::listing::TcbSnapshot`). Its `kind`
tells a socket from a half-open connection of a listener (`RowKind::Request`:
`TCP_SYN_RECV`, the SYN-ACK timer, no queues, no inode) and from one without a socket
in TIME-WAIT or FIN-WAIT-2 (`RowKind::TimeWait`: the time it waits yet);
of a listener the queues are the connections that wait for `accept` and, in
`sock_diag`, the most that may.
Data past a gap is held in `tcp::socket_buf::RecvBuf` as an ordered map of
disjoint runs, each charged the memory it takes plus the 576 bytes of an skb's
own structures (`SKB_TRUESIZE_OVERHEAD`). Together with the in-order data they
stay within `sk_rcvbuf` (`RecvBuf::can_ingest`), and the same sum counts against
`tcp_mem`. Past `sk_rcvbuf` `tcp::mem` first joins the runs that touch, if an eighth
of `sk_rcvbuf` was queued since it last did (`tp->rcv_collapse_credit`,
`tcp_collapse_ofo_queue`); if that is not enough, or past `tcp_mem`, it drops the
runs furthest from the gap (`tcp_prune_ofo_queue`), and no SACK block names what
was dropped. A FIN past a gap, with data or without, is held and named like the
data before it (`tcp::peer_fin`), and the segment that fills the gap ends the
stream (`tcp_ofo_queue`). The peer's FIN drops all that is still held. The in-order
data of both buffers is in pages (`ByteQueue`, lib spec §3.20) and a run is of at
most 16 KiB, as segments come under the connection lock: what there is no memory for
at the moment is left out, neither acknowledged nor reported, and the peer sends it
again.
A segment for a SYN-RECEIVED child passes `tcp_check_req`'s checks first, for
IPv4 and IPv6 alike: one whose acknowledgement number is not exactly our
initial sequence number plus one is answered with a reset, one outside the
window field of the SYN-ACK, with a timestamp that fails PAWS or with
an echo no SYN-ACK of ours carried with an ACK, a RST that fails any check is
ignored, and none of these changes the child. The acknowledgement number of a RST
does not count: at exactly the sequence number that comes next it ends the child,
elsewhere in the window it gets a challenge ACK. A peer that sends its SYN again
gets the SYN-ACK again at once; another SYN in the window, with or without an
ACK, is answered with a reset and ends the child (`embryonic_reset`).
Random bytes come through `ip_output::install_random_hook(fill, ready, stir)`;
through `stir` a device's MAC address goes into the pool when it is opened and
when the address changes (`add_device_randomness`).
`get_random_bytes` always answers, `get_random_bytes_seeded` also says whether
from the seeded pool, and `random_ready` whether that is seeded. The hash keys
behind initial sequence numbers, SYN cookies, ephemeral ports, IP IDs and RPS are
drawn once (`OnceKey`); one drawn before the pool is seeded is replaced when it
is.
The TSval of a segment is a clock of milliseconds plus an offset (`tcp::ts_offset`,
`OptionsState::ts_offset`), the upper half of the hash whose lower half is in the
initial sequence number (`secure_tcp_seq_and_ts_off`): two ends of a connection
always have the same one, SYN cookies and TIME-WAIT included. It is taken off a
TSecr before that is compared with the clock. `net.ipv4.tcp_timestamps` 1 stands for
this, 2 for timestamps without the offset and 0 for none.
With its SYN queue full a listener answers a SYN with a cookie and keeps
nothing for it (`tcp::syncookies`, Linux `net/ipv4/syncookies.c`): the
SYN-ACK's sequence number is a keyed hash over the namespace, both ends and
the peer's sequence number that also carries a minute counter and an MSS
index, and its timestamp carries the window scale and SACK the peer offered
(without timestamps neither is negotiated). An ACK that returns a cookie less
than two minutes old, while the listener or another of its `SO_REUSEPORT`
group issued one in the last two minutes, opens the connection; any other is
reset. One that reaches a half-open child of the same peer is dropped without
an answer. `net.ipv4.tcp_syncookies` 0 switches this off (the SYN is dropped),
2 answers every SYN this way.
The listener's `TCP_SYNCNT`, or `net.ipv4.tcp_synack_retries`, bounds the
retransmits of a queued child's SYN-ACK; once the SYN queue is more than half
full a child gets fewer, down to two, the more of the queue has timed out
before (`reqsk_timer_handler`). The timer runs whether or not the SYN or
SYN-ACK found a device to leave on. A child whose SYN-ACK finds none when it is
due again ends, unless the peer has answered it and it waits for room in the
accept queue. A SYN that reopens a TIME-WAIT connection is not limited by the
SYN queue, and the new connection's initial sequence number is the old one's
`SND.NXT` plus 65537. `tcp::mib` counts these steps per network namespace under
their `TcpExt` names in `/proc/net/netstat`. A listener ignores a segment with
RST, resets one with ACK that opens nothing, and ignores a SYN that also carries
FIN and one sent to a broadcast or multicast address.
A connecting socket (SYN-SENT) resets an acknowledgement of anything but its
SYN, or an echo of a timestamp none of its SYNs carried, and goes on waiting
(`tcp_rcv_synsent_state_process`); the first wrong acknowledgement brings the
next SYN forward to two jiffies from then. Every other segment without RST
passes `tcp_validate_incoming`'s checks before it is processed, for IPv4 and
IPv6 alike: PAWS, a sequence number within the receive window (and no data
past it while there is data left to read, `tcp_sequence`), no SYN, and an
acknowledgement number between `SND.UNA - min(largest window seen, bytes acknowledged)` and the
highest sequence number sent (RFC 5961 §5.2). A segment that fails changes
nothing, `ts_recent` included, and is answered with the current ACK, one that
acknowledges data never sent with a challenge ACK (`tcp_ack`). A late ACK without
data that fails PAWS is dropped in silence; an ACK that only repeats the latest ACK,
older by up to an RTO, is processed (`tcp_disordered_ack_check`). The receive window
that counts here ends at the furthest edge that was ever offered
(`tcp_max_receive_window`, `window::place`), though data is taken only within the
present one. Challenge
ACKs, those for an in-window RST among them, and answers to segments that carry
no data go out at most once per `net.ipv4.tcp_invalid_ratelimit` (500 ms) per
connection, and challenge ACKs about `net.ipv4.tcp_challenge_ack_limit` (no
limit) a second for the network namespace: from half the limit to one and a half
times it, drawn for each second, in the arithmetic of a `u32` as in Linux, so that 0
stands for a number of all of them.
`tcp::tw` has what is left of a connection that is over for its socket
(`tcp_time_wait`): one in TIME-WAIT, for a minute, and one in FIN-WAIT-2 whose socket is
closed, for as long as below. It is found by its two ends and its device, answers
without a socket and keeps the local port, and the connection's memory is given back. A
socket that is still open is TCP_CLOSE then, with what is left to read. In TIME-WAIT every
segment but a reset and a bare ACK at `RCV.NXT` is acknowledged, one without data within
`tcp_invalid_ratelimit` only once; a SYN that is no old duplicate goes to the listener;
and a reset at `RCV.NXT` ends it, unless it fails PAWS or `net.ipv4.tcp_rfc1337` is set. In
FIN-WAIT-2 a segment out of the window is acknowledged within the same limit
(`TCPACKSkippedFinWait2`), new data and a SYN in the window are reset, the peer's FIN leads
to TIME-WAIT, and a reset in the window ends the wait (`tcp_timewait_state_process`). A
network namespace has `net.ipv4.tcp_max_tw_buckets` of them at most, by default one for each
256 KiB of memory up to 262144; a connection past that is over at once
(`TCPTimeWaitOverflow`). An active open takes over the ends of one in TIME-WAIT if that had
timestamps (`tcp_twsk_unique`): from a bound port always, and from one that the kernel picks
as `net.ipv4.tcp_tw_reuse` says (2: on the loopback device alone), after
`tcp_tw_reuse_delay` milliseconds. A connection within the host leaves the same
(`tcp::tw::within`): the end that sent the first FIN, in FIN-WAIT-2 once its socket is closed
and in TIME-WAIT after the other end's FIN. A connect within the host takes it over by the
same rules, and a listener that takes the connect ends it at the other end (`TCP_TW_SYN`).
`tcp::mib` counts refusals, challenge
ACKs and the answers held back. The receive window is what is left of the last
window that was sent (`Tcb::rcv_adv` is its edge, `tcp::window`). A segment that
starts in it is taken whole, also past the edge when there is nothing left to
read: `RCV.NXT` is beyond the edge then and the window closed until the next one is
sent, so a connection holds no more than `sk_rcvbuf` and one segment. With a closed
window data is dropped (`TCPZeroWindowDrop`) and answered at once; a FIN without data
is taken. The peer's window in a SYN or SYN-ACK is taken as it stands, never
scaled (RFC 7323 §2.2), and one without an MSS option stands for 536 bytes, over
IPv6 for 1220.
A pure ACK is numbered with the highest sequence number sent, or with the end
of the peer's window once it has shrunk that to end before it
(`tcp_acceptable_seq`).
Both active and passive opens retain the interface and next hop from the
same route. ARP lookup, queued SYN or SYN-ACK transmission, and neighbour
retry all use that interface, including for sockets without a binding.
`local_ports` keeps `net.ipv4.{ip_local_port_range, ip_local_reserved_ports,
ip_unprivileged_port_start, ip_autobind_reuse}` of each network namespace (defaults 32768-60999,
none, 1024, 0) and picks every port the kernel hands out, for IPv4 and IPv6.
`LocalPorts::of(ns, sk_range)` is the namespace's range narrowed by a socket's
`IP_LOCAL_PORT_RANGE`; none of its walks gives out a reserved port.
- `connect_port`, an active open without a bound port: from an offset keyed by
  the namespace, both addresses and the remote port, which advances by a small
  random step (RFC 6056 §3.3.4), first the ports with the parity of the lower
  bound, then the others (`__inet_hash_connect`). Ports that sockets were bound
  to are left out for every active open, the kernel's own included; the socket
  layer names them (`tcp::core::set_bound_ports`). A socket with a range of its
  own takes both parities in turn.
- `bind_port`, TCP `bind` to port 0: from a random port on, the parities in the
  opposite order; with `SO_REUSEADDR` the lower half of the range first
  (`inet_csk_find_open_port`). When none is left, `ip_autobind_reuse` (0 by
  default) lets sockets with `SO_REUSEADDR` that do not listen share one.
- `udp_port`: from a random port on in random odd steps (`udp_lib_get_port`).
A bound address and port are kept by an active open of either family.
`tcp::port_users` has every connection by its local port until nothing is left
of it, TIME-WAIT included, with what decides who may share the port
(`tcp::core::set_port_sharing`, inherited from a listener). `any` is the walk of
`inet_csk_bind_conflict` for a `bind` above this stack, which
`all_reuse_address` spares one that sets `SO_REUSEADDR`; `is_bound` keeps an
active open off a port that a `bind` took, also after the listener is closed.
A send bound to a device (SO_BINDTODEVICE) routes with that output device,
as `flowi4_oif` does: `route::route_lookup_oif_in(ns, dst, oif)` considers
only routes through `oif` and otherwise treats the destination as on-link
there, and the next hop is looked up and resolved in that device's neighbour
table (`tcp_stack::neigh_start_on`, `send_arp_request_on`); resolution
timers retransmit on the neighbour's own device. A multicast destination is
never resolved: it leaves at once for `udp_sock::ip_eth_mc_map(group)`
(01:00:5e + the group's low 23 bits), as `arp_mc_map` gives a NUD_NOARP
neighbour.
IPv4 UDP and ICMP echo resolve the next hop on the device selected by the
destination route, including for unbound sockets when interfaces share a
gateway. TCP active opens, UDP and ICMP echo requests use the route's preferred
source unless the caller supplies a source address. An echo reply to a local
unicast address uses the address that received the request. ARP solicitation
prefers an address on the egress interface that covers the next hop.
A UDP send to an unresolved next hop queues each complete post-netfilter
frame on that neighbour through `neigh_output_on`, as the other protocols do,
and reports success without blocking. Learning the neighbor MAC patches and
transmits every queued frame after releasing the queue lock. A frame the full
queue drops is not reported to the sender. Interface unregister, interface
movement between network namespaces, and network namespace teardown discard
their pending frames. Resolution giving up discards them too, and the socket
hears of it as of an ICMP host unreachable (`arp_error_report`).
ICMP errors quoting a UDP datagram reach sockets bound to the exact source
address or to `INADDR_ANY` (`__udp4_lib_lookup`), and Parameter Problem is
delivered like Destination Unreachable and Time Exceeded.
`udp_sock::SockError::linux_errno()` /
`udp_sock::icmp_err_convert(type, code) -> Option<(errno, hard)>` give the
Linux errno and hard/soft class of a queued ICMP error as `udp_err` derives
them, from the shared `tcp::core::ICMP_UNREACH_ERRNO` /
`ICMP_UNREACH_FATAL` (`icmp_err_convert[]`) table: Fragmentation Needed
`EMSGSIZE` hard, Parameter Problem `EPROTO` hard, Time Exceeded
`EHOSTUNREACH` soft, Source Quench / Redirect not reported. ICMP echo
payloads above `icmp_sock::ICMP_ECHO_MAX_PAYLOAD` fail
`IcmpError2::MsgTooLong` (Linux `EMSGSIZE`).

Native IPv6 UDP transmission enforces the minimum of the interface MTU,
socket `IPV6_MTU`, and learned destination PMTU, which from
`IPV6_PMTUDISC_PROBE` on does not count. An ICMPv6 Packet Too Big
message sets the last one when it quotes a packet that a UDP socket of the
namespace sends (`install_udp6_socket_hook`, `__udp6_lib_err`), a WireGuard
device's, a TCP segment on its way (`tcp::core::packet_too_big6`,
`tcp_v6_err`) or any ICMPv6 message, whether this host sent it or not (`icmpv6_err`), and
reports an MTU of at least 1280 that is smaller than the known
one. It lasts ten minutes (`ip6_rt_mtu_expires`), for at most 5120
destinations per namespace; the oldest makes room. An IPv6 TCP connection
sends segments that fit it and its device's MTU. Of those on their way it sends
the ones that were longer again in the new size (`tcp_v6_mtu_reduced`): the
connection is in the Loss state then, but with its window unchanged in segments,
without an undo and without counting a timeout (`tcp_simple_retransmit`). A
message whose MTU does not make its segments smaller changes nothing.
Datagrams exceeding that MTU return `EMSGSIZE` when `IPV6_DONTFRAG` is set
or the discovery mode preserves DF semantics; modes for which Linux
`ip6_sk_ignore_df` permits source fragmentation emit RFC 8200 Fragment
headers with one identification and eight-byte-aligned non-final payloads.
Packets retained during neighbor discovery preserve the MTU decision and are
fragmented only after resolution, before device transmission.

Received IPv4 fragments addressed to this host are reassembled by
`ip_fragment::ip_defrag` at Linux's `ip_local_deliver` point: after the input
routing decision and before netfilter LOCAL_IN, which sees the whole datagram.
Fragments to forward are not reassembled, except where flows are tracked: there
`ip_defrag_user` does it at PRE_ROUTING, and `ip_forward::try_forward_from` sends
the datagram on in fragments no larger than the largest it came in
(`Reassembled::frag_max_size`, `ip_output::ip_refragment`), with DF if that one
had it; with DF that one has to fit the egress MTU. Queues are keyed by
(namespace, user, saddr, daddr, id, protocol) and follow `ip_frag_queue` /
`inet_frag_queue_insert`: an overlapping fragment discards the whole queue,
one wholly inside an existing run is a dropped duplicate, a non-final
fragment's length is truncated to a multiple of 8, and a datagram longer
than 65535 bytes fails. A fragment that came through other IPsec SAs than those
before it, or through none, discards the queue too (`IPFRAG_MIXED_SECPATH`). Over `IPFRAG_HIGH_THRESH` (4 MiB per namespace) every
fragment is refused. The runs of a queue are an ordered map, so a fragment
costs one lookup whatever is queued. A run is held in pieces of at most 16 KiB, since
fragments come under a spinlock; one that there is no memory for is lost, and the
datagram is put together in one buffer once the lock is free. IPv6 reassembly holds
its fragments the same way. A queue older than `IPFRAG_TIME_NS` (30 s)
is freed by `ip_fragment::tick` from the net timer pump, sending ICMP Time
Exceeded code 1 quoting the first fragment when offset 0 had arrived.
`ip_fragment::ip_defrag_csum(ns, iface, packet, csum_unnecessary) ->
Option<Reassembled { packet, csum_unnecessary }>` carries each fragment's
checksum state: as in `inet_frag_reasm_finish`, the datagram keeps
`CHECKSUM_UNNECESSARY` only when every queued fragment had it, else its
transport checksum is verified in software over the whole payload. IPv6
reassembly (`ipv6_stack::reassemble_in`) follows the same rule. Its
queues are keyed by (namespace, saddr, daddr, id), and by the arrival
interface for a link-local or multicast destination. Overlapping fragments
discard the datagram (RFC 5722); a packet that is whole despite its Fragment
header is not queued (RFC 6946). Over `IPV6_FRAG_HIGH_THRESH` (4 MiB per
namespace) every fragment is refused. A queue is freed 60 s after its first
fragment, sending ICMPv6 Time Exceeded code 1 by
the interface the fragments came from when offset 0 had arrived.
`ip_fragment::stats_in(ns)` returns the ReasmReqds / ReasmOKs /
ReasmFails / ReasmTimeout counters `/proc/net/snmp` reports.

Procfs network snapshot hooks accept the namespace ID selected when the file
was opened. Socket tables, neighbours, routes, IPv6 addresses, interface
counters, and aggregate statistics all query that namespace. The device
table includes its loopback and interfaces owned by it. Driver-only interfaces
without a namespace assignment belong to the initial namespace.
TCP snapshots expose Linux `get_tcp4_sock` transport fields rather than
placeholders: the active timer and USER_HZ deadline, retransmit/probe counts,
RTO, how long an ACK waits (`icsk_ack.ato`), quick and ping-pong mode,
congestion window, and slow-start threshold.
`tcp_info(id)` snapshots the authoritative live TCB fields used by Linux
`TCP_INFO`: state, congestion state, negotiated options/scales, timer and RTT
metrics, MSS/window values, queue depth, and retransmission state. `snd_cwnd`, `snd_ssthresh`
and `unacked` count segments (`tp->packets_out`). Metrics the
stack does not track are omitted and the socket ABI reports them as zero.
Per-TCB transport controls are effective, not passive metadata:
`TCP_SYNCNT` selects the SYN retransmit limit and blocking-connect deadline
(0, a socket that never set it, takes `net.ipv4.tcp_syn_retries`);
`TCP_RTO_MAX_MS` / `TCP_RTO_MIN_US` bound the retransmission timeout;
`TCP_NOTSENT_LOWAT` backpressures writes at the unsent-byte threshold;
`TCP_THIN_LINEAR_TIMEOUTS` suppresses exponential RTO growth for thin flights;
`TCP_THIN_DUPACK` is retained as Linux's accepted no-op (and reads back zero);
and `TCP_DEFER_ACCEPT` keeps connections half-open until data arrives or the
configured time is over.
DHCP reply and DNS side channels are keyed by the ingress interface's network
namespace. The final namespace reference reclaims its TCP, UDP, raw, ICMP,
ARP-resolution, DHCP, route, and netfilter state; physical interfaces return
to the initial namespace without retaining dead-namespace routes.

`NETLINK_AUDIT` reports a disabled zeroed `audit_status` for `AUDIT_GET` and
an empty completed `AUDIT_LIST_RULES` list (with or without `NLM_F_DUMP`).
`AUDIT_SET` and the other configuration writes (`AUDIT_ADD_RULE`,
`AUDIT_DEL_RULE`, `AUDIT_TRIM`, `AUDIT_MAKE_EQUIV`, `AUDIT_TTY_SET`,
`AUDIT_SET_FEATURE`) return `EPERM` because Linux uid and capability bits do
not confer NARF audit authority. Obsolete `AUDIT_LIST`/`AUDIT_ADD`/`AUDIT_DEL`
and unimplemented read queries return `EOPNOTSUPP`; unknown message types
return `EINVAL` (`audit_netlink_ok`).

`NETLINK_CRYPTO` (protocol 21, `narf_net::netlink_crypto`) answers
`crypto_user` against the crypto API registry. `CRYPTO_MSG_GETALG` reports
the first registration (in registration order) whose driver name — or, with
no driver given, algorithm name — matches after the `cru_type`/`cru_mask`
flag filter, as `struct crypto_user_alg` (module `kernel`, `cru_refcnt` = 2 +
users: the lookup holds one; a dump reports 1 + users) plus `CRYPTOCFGA_PRIORITY_VAL` and the type's report attribute
(`REPORT_HASH` for every hash, `REPORT_BLKCIPHER`, `REPORT_AEAD`,
`REPORT_RNG`, `REPORT_AKCIPHER`, `REPORT_KPP`, `REPORT_SIG`; a KEM has
none); with `NLM_F_DUMP` it reports every registration, as it is read,
then `NLMSG_DONE`. `cru_flags` carries the `CRYPTO_ALG_TYPE_*` bits,
`CRYPTO_ALG_TESTED` for a passed self-test, `CRYPTO_ALG_ASYNC |
CRYPTO_ALG_KERN_DRIVER_ONLY` for an offload driver and `CRYPTO_ALG_INSTANCE`
for a template instance (a driver name with arguments). `UPDATEALG` (exact
driver match; a priority needs a driver name) removes the instances built on
the driver and sets its priority; `DELALG` deletes an instance nothing uses
(`EBUSY` while one does, `EINVAL` for a core algorithm); `NEWALG`
instantiates a template (`EEXIST` if it is registered); `DELRNG` succeeds
with nothing to free. All four need `CAP_NET_ADMIN` in the initial user
namespace for opener and sender (`EPERM`). `CRYPTO_MSG_GETSTAT` is
`-ENOTSUPP` (524), types past it `EINVAL`, a short `crypto_user_alg` or an
unterminated name `EINVAL`, a short `CRYPTOCFGA_PRIORITY_VAL` `ERANGE`. Acks
follow `netlink_ack` (`NETLINK_CAP_ACK` caps the echoed request).

AF_NETLINK sockets retain their bound `sockaddr_nl` port ID and group mask,
support a connected kernel or userspace destination, auto-bind before the
first send, and expose Linux `SOL_NETLINK` membership and feature-option
round trips. Group membership is not limited to the legacy 32-bit
`sockaddr_nl.nl_groups` mask; `NETLINK_ADD_MEMBERSHIP`,
`NETLINK_DROP_MEMBERSHIP`, and `NETLINK_LIST_MEMBERSHIPS` retain and report
the full group-number bitmap. A protocol has 32 groups, rtnetlink `RTNLGRP_MAX`
(39), and generic netlink those of its registered families in whole words of 64
(`netlink_generic::multicast_groups`): a group above that is `EINVAL`, and the
bitmap has that size once the socket has asked for a group
(`netlink_realloc_groups`). Joining (by `bind` too) and leaving a group needs
CAP_NET_ADMIN over the socket's network namespace (EPERM), except for the
families that NARF implements and Linux registers with `NL_CFG_F_NONROOT_RECV`:
route, sock_diag, uevent and generic netlink, and audit, where a join needs CAP_AUDIT_READ
(`audit_multicast_bind`). Explicit port IDs are unique within each netlink protocol
and network namespace (`EADDRINUSE`). A socket that asks for none gets the
process ID, or when that is taken one below -4096 as a signed number
(`netlink_autobind`).
When `NETLINK_PKTINFO` is enabled, `recvmsg` emits a `SOL_NETLINK` /
`NETLINK_PKTINFO` control message whose `nl_pktinfo.group` identifies the
multicast group of the datagram actually dequeued (zero for unicast replies).
`sendto` or connected send to a live userspace port delivers one datagram and
reports the sender's port ID through `recvfrom`; a missing destination returns
`ECONNREFUSED`, and so does one that is connected to another port ID
(`netlink_getsockbyportid`). A send to a group reaches its members, if any, and
then goes to the port ID of its address as well, whose result is that of the call;
port ID 0 is the kernel.
Both stay in the sender's network namespace, and a destination other than the
kernel, in `sendto` or `connect`, needs CAP_NET_ADMIN over it (`EPERM`) except
for `NETLINK_USERSOCK` (`NL_CFG_F_NONROOT_SEND`). The notifications of a route
request reach the subscribed sockets of the request's namespace.
A protocol with no registered kernel responder retains
user-to-user port-ID delivery, but a send to kernel port ID zero returns
`ECONNREFUSED` instead of silently discarding the request. Kernel-originated
messages use port ID zero. A send may contain
multiple `NLMSG_ALIGN`-framed requests; replies preserve request order and
sequence numbers. `NLM_F_ACK` requests receive `NLMSG_ERROR` with error zero
after successful handling. As in `netlink_rcv_skb`, a message with an invalid
`nlmsg_len` ends the datagram without an answer, and the send still succeeds;
a message that is no request, or a control message, is acknowledged if it asks
for that and ignored otherwise. A generic-netlink message without a whole
`genlmsghdr` is answered with `EINVAL` if its family exists.
`SIOCINQ`/`FIONREAD` reports the complete size of the next queued route or
generic-netlink datagram without consuming it.
`MSG_PEEK` copies the next queued route or generic-netlink datagram without
advancing the queue.
When a receive buffer is short, only its capacity is copied. `MSG_TRUNC`
returns the complete datagram length; `recvmsg` also sets its output
`msg_flags` to `MSG_TRUNC`.

### 3.6a AF_PACKET (`raw_sock`) and classic BPF (`cbpf`)

`raw_sock` is the kernel half of Linux `net/packet/af_packet.c`.
`PacketSock::create(ns, type, protocol_be, rcvbuf)` registers the protocol
hook for a non-zero protocol (`packet_create`); `bind(name, ifindex,
protocol_be)` is `packet_do_bind` (`ENODEV`; a down device leaves the hook
off with `sk_err = ENETDOWN`); `recv(peek)` reports a pending `sk_err` first,
then the head `PacketRecord` (`EAGAIN` when empty); `sendmsg(data, sockaddr)`
is `packet_snd` / `packet_sendmsg_spkt` with Linux's errno order;
`check_send(len, name)` is what they judge before they copy the data;
`mc_add`/`mc_drop` are `packet_mc_add`/`packet_mc_drop` (at most 2340
different memberships of a socket, `ENOBUFS`; Linux has no limit);
`take_statistics`, `take_error`, `inq`, `poll_mask`, `readiness` (a durable
cell set on every enqueue, error and device event), `set_filter`,
`set_rcvbuf`, `with_opts` and `release` complete the surface.

Transmit timestamps: `sendmsg_sockc(data, sockaddr, sockc, txtime,
priority)` is `packet_snd` with the send's `sock_tstamp::Sockcm`
(`skb_setup_tx_timestamp`); `sendmsg_tsflags(.., tsflags, ..)` stores
`tsflags` as the socket's `SO_TIMESTAMPING` flags first (in-kernel callers)
and sends with `sockcm_init`'s cookie. `PacketSock::tstamp()` is the
socket's `SockTstamp`; `create_with_tstamp` lets the socket layer own it.
The request, its reports and `complete_tx_timestamp` are §3.6b's
(`raw_sock` re-exports `TxTstamp`, `skb_tx_timestamp`,
`complete_tx_timestamp` and the `SOF_TIMESTAMPING_*` flags it used to
define). Reports reach `recv_timestamp()` as `PacketRecord`s with
`timestamp_error` (`ENOMSG`), `tstamp_info` (`SCM_TSTAMP_*`), `tstamp_key`
(`OPT_ID`) and `opt_stats`, charged to `SO_RCVBUF` like received frames.

### 3.6b Socket timestamping (`sock_tstamp`, Linux `SO_TIMESTAMPING`)

The protocol-independent half of `SO_TIMESTAMPING` for every socket family
(net/core/sock.c, skbuff.c, socket.c, timestamping.c, ptp_classifier.c):

- `SockTstamp` is a socket's `sk_tsflags`, `sk_tskey`, `sk_bind_phc` and
  `SOCK_TSTAMP_NEW` (shared with `SO_TIMESTAMP{,NS}_NEW`), with `sk_is_tcp`,
  the opener's `CAP_NET_RAW` and its `ErrQueue` (`sock_queue_err_skb`).
  `set_timestamping(optname, SoTimestamping, tcp_base, bound_dev, ns)` is
  `sock_set_timestamping` (its checks in Linux's order; a TCP key starts at
  `snd_una`, `write_seq` with `OPT_ID_TCP`; `BIND_PHC` is `EOPNOTSUPP`
  unbound and `EINVAL` bound, NARF having no PHC virtual clocks);
  `get_timestamping(optname)` is `sk_getsockopt`.
- `Sockcm` is a send's cookie: `init` (`sockcm_init`), `cmsg_timestamping`
  / `cmsg_ts_opt_id` (`__sock_cmsg_send`; `parse_cmsg_*` for a socket-free
  parser).
- `TxReq` is one send's request (`tx_flags`, `tskey`, `skb->sk`, TCP's
  `txstamp_ack` and statistics): `sock_tx_timestamp` (packet sockets),
  `ip_append` (`ip_setup_cork` + `__ip_append_data`, with `abort` for the
  `hold_tskey` path), `tcp_tx_timestamp`. `frame_tstamp(frame, dev, ..)`
  makes the frame's `Arc<TxTstamp>` and, for `SKBTX_HW_TSTAMP` on a device
  whose owned-frame hook takes `TxTiming` (`NetIfaceSnapshot::takes_tx_timing`),
  the cookie; `attach_tstamp`, `tstamp_frame` and `xmit_tstamped` put a
  request on a frame (a timestamped send leaves owned). A device without
  timing support sends the frame without a hardware timestamp. At most 1024
  hardware requests are in flight; more leave unstamped.
- `TxTstamp` (`Frame::tx_tstamp`) lives as long as the frame or a driver's
  reference: `skb_tx_timestamp()` (`skb_clone_tx_timestamp`, then
  `SCM_TSTAMP_SND` with `SKBTX_SW_TSTAMP` unless `set_in_progress()` and no
  `OPT_TX_SWHW`), `tstamp_sched()` (`__dev_queue_xmit`'s
  `SCM_TSTAMP_SCHED`), `keep()`, `cookie()`. The device layer stamps
  `SCHED` on `xmit_frame*` / `try_xmit_frame` (not on `PACKET_QDISC_BYPASS`)
  and calls `tx_handed_off()` when a driver hook accepts an owned frame: a
  driver that made no `skb_tx_timestamp` call is stamped then, never twice.
  `complete_tx_timestamp(name, event)` is `skb_tstamp_tx` with
  `skb_hwtstamps` by cookie; an `event.error` frees the request silently.
  Reports follow `__skb_tstamp_tx` / `__skb_complete_tx_timestamp`
  (`OPT_TSONLY`, `OPT_STATS`, `OPT_ID`, `net.core.tstamp_allow_data` of the socket's
  namespace) and reach the `ErrQueue` as `TstampSkb`.
- `TcpTsMark` / `tcp_ack_tstamp(mark, ttl)` and `TcpOptStats::encode()`
  (`tcp_get_timestamping_opt_stats`, 64-bit layout) serve TCP (§3.7). `Reported` has
  what the statistics say of the packets: when the segment was to leave, by
  `CLOCK_MONOTONIC`, and the TTL of the ACK in the report about that, which
  within the host is the one that the other socket has (`End::ttl_of_other`).
- Receive: `sock_recv_timestamp(mode, tsflags, &RxSkbTstamp, data)` and
  `tcp_recv_timestamp(mode, tsflags, sw, hw)` return the control messages
  (`(level, type, data)`) Linux emits, in its order. The receive core holds
  `RxTstampScope::enter(meta.timestamp_ns)` while protocol handlers run;
  sockets read `current_rx_hwtstamp()`.
- PHY timestamping: `MiiTimestamper` (`rxtstamp`, `txtstamp`) registered
  per device with `register_mii_timestamper(dev, ts, default_timestamp)`.
  `skb_clone_tx_timestamp` hands a `PhyTxSkb` clone of a PTP frame
  (`ptp_classify_raw`) to the PHY, `skb_complete_tx_timestamp(clone, ns)`
  reports it; `skb_defer_rx_timestamp(dev, frame, meta)` (called by
  `tcp_stack::rx_handler*` before the receive core) lets the PHY hold a PTP
  frame, `skb_complete_rx_timestamp(dev, frame, meta, ns)` re-enters it.

Delivery: `tcp_stack::rx_handler` calls `netif_receive(dev, frame)` after any
XDP program and before L3 (`__netif_receive_skb_core`): frames of a device
that is not up are not delivered; `eth_type_trans` sets the packet type and
protocol; a VLAN tag is split off before the `ETH_P_ALL` taps (reported in
auxdata) and, unclaimed, makes the frame `PACKET_OTHERHOST` for the
protocol's own hooks. Every kernel transmit goes through
`NetIfaceSnapshot::xmit(frame)` (the driver hook is private), which first
runs `dev_queue_xmit_nit`: `ETH_P_ALL` hooks on the device see the frame as
`PACKET_OUTGOING`, except hooks with `PACKET_IGNORE_OUTGOING` and the sending
packet socket itself (`xmit_from(frame, protocol, origin)`). `xmit_direct`
is `dev_direct_xmit` (`PACKET_QDISC_BYPASS`, no taps); modern `packet_snd`
maps a driver/qdisc drop to packet-socket `ENOBUFS`, while legacy
`packet_sendmsg_spkt` ignores it as Linux does. XDP `XDP_TX`/redirect
(`send_on`, `send_on_in`) bypass the taps as in Linux. `set_link_state`
and `set_net_ns` raise `netdev_event` (`NETDEV_UP`/`DOWN`/`UNREGISTER`).
Hook order is Linux's: a hook registered (`dev_add_pack`: socket creation,
bind, `NETDEV_UP`, a fanout group's first member) goes to the head of its
list, so each list runs newest first, sockets and fanout groups
interleaved; `ptype_all` walks the namespace's unbound hooks then the
device's, the protocol hooks the namespace's, then `orig_dev`'s, then
`skb->dev`'s (`__netif_receive_skb_core`, `dev_queue_xmit_nit`).
`iface::by_index_in`, `dev_set_promiscuity`, `dev_set_allmulti`,
`dev_hw_addr_add`/`del` model `dev_get_by_index`, the promiscuity/allmulti
reference counts (`NetIfaceSnapshot::promisc`/`allmulti`) and the device
address lists. LINUX-GAP: NIC drivers do not reprogram their receive filters
from those counts (`ndo_set_rx_mode`).

Fanout (`fanout_add`, `packet_rcv_fanout`): `PacketSock::fanout_add(type_flags,
id, max_num_members)` (setsockopt `PACKET_FANOUT`, an int `id | type_flags <<
16` or `struct fanout_args`) joins group `id` of the socket's namespace:
`EINVAL` for an unknown mode, `ROLLOVER` with `FLAG_ROLLOVER`, `UNIQUEID` with
an id, more than `PACKET_FANOUT_MAX` members, other flags or another
`max_num_members` than the group's, a mode, protocol or device other than the
group's, or a socket without a protocol; `EALREADY` for a second join;
`ENOSPC` for a full group (default 256). `UNIQUEID` picks a free id
(`fanout_find_new_id`) and is not kept in the flags. A member's own hook
leaves the lists and the group's takes its place (`__fanout_link` /
`__fanout_unlink` keep Linux's member order); a member cannot rebind
(`EINVAL`); the last member's release removes the group. The group hook
picks one member per frame: `HASH` `reciprocal_scale(__skb_get_hash_symmetric,
num)`, `LB` `atomic_inc_return(rr_cur) % num`, `CPU` the current CPU, `RND`,
`QM` `skb_get_queue_mapping` (RX queue + 1), `ROLLOVER` (and
`FLAG_ROLLOVER` after any mode) moving off members without room
(`packet_rcv_has_room`: more than a quarter of `SO_RCVBUF` free is normal,
`PACKET_SOCK_PRESSURE`, `fanout_flow_is_huge` over a 16-entry hash
history) with the `tp_all` / `tp_huge` / `tp_failed` counts of
`PACKET_ROLLOVER_STATS`; `CBPF` the return of the classic program given by
`PACKET_FANOUT_DATA` (`fanout_set_data_cbpf`; member 0 without one).
`FLAG_DEFRAG` reassembles IPv4 fragments for the group first
(`ip_fragment::ip_check_defrag`, queues of user `IP_DEFRAG_AF_PACKET` that
send no ICMP on expiry; the datagram keeps the first fragment's MAC header
and loses its hash). `FLAG_IGNORE_OUTGOING` keeps an `ETH_P_ALL` group off
transmitted frames, which also skip the sender's own group. getsockopt
`PACKET_FANOUT` reads `id | type << 16 | flags << 24`. `EBPF` picks the
member by the return of the `BPF_PROG_TYPE_SOCKET_FILTER` program given by
`PACKET_FANOUT_DATA` (`PacketSock::fanout_set_data_ebpf`, a u32 fd;
`fanout_demux_bpf` runs it from the network header; member 0 without one).
LINUX-GAP: NARF has no packet rings, so room is the socket queue's only.

Socket filters: `sk->sk_filter` is `raw_sock::SkFilter` — `Classic`
(`SO_ATTACH_FILTER`, `cbpf`) or `Ebpf(Arc<dyn SkFilterProg>)`
(`SO_ATTACH_BPF`, `sk_attach_bpf`: a u32 fd naming a
`BPF_PROG_TYPE_SOCKET_FILTER` program, `EBADF` / `EINVAL` from
`bpf_prog_get_type`, `EPERM` while `SO_LOCK_FILTER` holds); attaching one
replaces the other and `SO_DETACH_FILTER` removes either.
`PacketSock::set_sk_filter`; `run_filter` hands an eBPF program a
`raw_sock::SkFilterSkb` (`data` from the socket's data offset, protocol,
packet type, ifindex) and its return is the snap length, 0 dropping.
Raw, ping and UDP sockets of both address families run theirs too, that of UDP
(`udp_rx::Filtered`) from the UDP header on.
LINUX-GAP: TCP sockets keep an attached filter but do not run it
on receive (`tcp_filter` in `tcp_v4_rcv`), as for classic filters.

Monitor capture takes a separate `raw_sock::monitor_receive` path from the
current `MonitorRxToken` publisher. It uses `ETH_P_802_2`, `PACKET_OTHERHOST`,
`ARPHRD_IEEE80211_RADIOTAP` and network offset zero. Both RAW and DGRAM
receivers obtain the complete radiotap plus MPDU; no Ethernet source address,
VLAN or protocol dissection is invented (`sll_halen = 0`). ETH_P_ALL and
ETH_P_802_2 hooks receive it, with normal socket filters, queue bounds,
readiness and namespace matching. The ordinary Ethernet receive tap refuses
monitor devices. Injected radiotap frames reach the outgoing taps with
`PACKET_OUTGOING` and network offset zero (§3.1a).

`cbpf::Program::from_bytes` is `bpf_check_classic` + `check_load_and_stores`
(`None` = `EINVAL`); `cbpf::run(prog, skb)` interprets the program with the
semantics of its eBPF translation: 32-bit ALU, shifts masked to 31, division
or modulo by a zero X returns 0, a failed packet load returns 0, `SKF_NET_OFF`
/ `SKF_LL_OFF` relative loads, and every `SKF_AD_*` ancillary load
(`SKF_AD_PAY_OFFSET` dissects Ethernet IPv4/IPv6 only — LINUX-GAP for other
encapsulations).

### 3.6c IPsec (`xfrm`, Linux `net/xfrm`, `esp4/6`, `ah4/6`)

`net/src/xfrm/` is the IPsec layer that strongSwan, libreswan and
`ip xfrm` drive over `NETLINK_XFRM`, following RFC 4301/4302/4303/4106/
4309/4543/7634/3948/8229/3173 and the `xfrm.h` uapi:

- **State.** `xfrm::net(ns)` is a namespace's `NetXfrm`: the SAD
  (`state.rs`: lookup by SPI/proto/daddr/family and mark, larval SAs,
  `ALLOCSPI`, `find_acq`/`state_find`, soft/hard byte, packet, add and use
  lifetimes on a 1 s timer, `XFRMA_REPLAY_THRESH`/`ETIMER_THRESH`, marks,
  `if_id`, `XFRMA_SA_DIR`), the SPD (`policy.rs`: in/out/fwd, priorities,
  selectors, templates, `SETDEFAULT`, policy lifetimes) and the
  `LINUX_MIB_XFRM*` counters (`Mib`, `stat_snapshot`). `remove_namespace`
  drops both. A namespace other than the initial one has at most 4096
  states and 4096 policies (`-ENOMEM`; Linux has no number). `alloc_spi`
  gives an SPI of the range that no SA of the protocol has, as long as there is
  one, else `-ENOENT`.
- **Finding an SA** (`hash.rs`, `xfrm_hash.c`). SAs are in hash chains by
  destination, source and `reqid`; by the two addresses; by SPI; by ACQUIRE
  sequence; by `serial`; and by device and offload handle. The number of
  chains, which GETSADINFO reports, doubles from 8 up to 2^20 as SAs come. Of
  several SAs that fit, a lookup gives the newest. For output `state_find`
  takes SAs from the flow's or template's source, and only when there is none
  of these an SA for any source (`::`, `0.0.0.0`). A tunnel template without a
  source stands for the source of the route to its peer (`xfrm_get_saddr`).
- **Routing** (`output::Way`, `xfrm_dst_lookup`). The packets of an SA are routed
  by its addresses, the mark of `XFRMA_SET_MARK` (none without it), the type of
  service of the packet inside, the SA's protocol, or UDP or TCP with the ports
  of `XFRMA_ENCAP`, and out of the `link` of an xfrm interface. Those of a
  transport mode SA are routed by their own addresses, protocol and ports.
  `states`, GETSA and `SADB_DUMP` list the newest first.
- **Finding a policy** (`spd.rs`). A policy whose selector has at least as many
  bits of the local and of the remote address as `XFRMA_SPD_IPV4_HTHRESH` /
  `XFRMA_SPD_IPV6_HTHRESH` say (32/32 and 128/128 at first; NEWSPDINFO moves
  the policies there are) is in a hash chain of these bits. The others are,
  for each direction, type, family and `if_id`, in a radix tree of destination
  prefixes with one of source prefixes at each; a lookup visits only prefixes
  the packet is in. Of the policies that fit, a packet-offload one counts
  first, then the lowest priority, then the oldest. Indexes are hashed too.
- **Transforms.** `replay.rs` is the legacy, bitmap and ESN windows.
  `algo.rs` maps Linux algorithm names (`xfrm_algo.c`'s table) onto
  `narf_crypto::api` transforms; keys are `Zeroizing` and freed with
  the SA.
- **Netlink.** `netlink::handle(ns, admin, portid, datagram)` is
  `xfrm_netlink_rcv`: NEWSA/UPDSA/DELSA/GETSA (+dump with
  `XFRMA_PROTO`/`XFRMA_ADDRESS_FILTER`), ALLOCSPI, FLUSHSA,
  NEWPOLICY/UPDPOLICY/DELPOLICY/GETPOLICY (+dump), FLUSHPOLICY,
  POLEXPIRE, EXPIRE (user), NEWAE/GETAE, GETSADINFO, GETSPDINFO/
  NEWSPDINFO, SETDEFAULT/GETDEFAULT, MIGRATE, MIGRATE_STATE, with
  Linux's minimum sizes, attribute policy and acks. Every message needs
  `CAP_NET_ADMIN` (`-EPERM`). Kernel events (ACQUIRE, EXPIRE, POLEXPIRE,
  NEWSA/DELSA, policy changes, NEWAE, MAPPING, MIGRATE, MIGRATE_STATE)
  go through the sink set by `install_event_sink`.
- **Sub policies** (`CONFIG_XFRM_SUB_POLICY`). `XFRMA_POLICY_TYPE`
  (`struct xfrm_userpolicy_type`) takes `XFRM_POLICY_TYPE_MAIN` and
  `_SUB` (others `-EINVAL`) on NEWPOLICY/UPDPOLICY, GETPOLICY/DELPOLICY,
  POLEXPIRE, FLUSHPOLICY, ACQUIRE and MIGRATE, and every policy message
  and the FLUSHPOLICY event carry it (after the templates).
  `policy_lookup` tries sub policies first (`policy_lookup_bytype` takes
  one type). Output with a sub policy adds the main OUT policy for the
  flow; inbound checks add the main IN policy (in the IN direction for
  a FWD check too, as Linux does); a non-ALLOW one of them blocks, more
  than `XFRM_MAX_DEPTH - 1` templates together drop (`XfrmInBufferError`
  / `XfrmOutPolError`, as for a single policy), and for IPv6 the SAs /
  templates are sorted into Linux's processing order
  (`__xfrm6_state_sort_cmp` / `__xfrm6_tmpl_sort_cmp`).
- **Migration** (`migrate.rs`, `CONFIG_XFRM_MIGRATE`). MIGRATE
  (`struct xfrm_userpolicy_id` + one to six `XFRMA_MIGRATE`
  `struct xfrm_user_migrate`, optional `XFRMA_KMADDRESS`,
  `XFRMA_POLICY_TYPE`, `XFRMA_ENCAP`, `XFRMA_IF_ID`) finds the policy
  (`-ENOENT`), copies each named SA onto its new addresses with keys,
  replay state and lifetimes, rewrites the matching tunnel/BEET
  templates (none matched: `-ENODATA`, nothing changed), deletes the old
  SAs and multicasts XFRM_MSG_MIGRATE (selector, direction,
  KMADDRESS, ENCAP, POLICY_TYPE, the entries) to `XFRMNLGRP_MIGRATE`.
  MIGRATE_STATE (`struct xfrm_user_migrate_state`) moves one SA by its
  triple with a new reqid, selector (or the `UPDATE_H2H_SEL` host
  selector), mark, output mark and encapsulation, and reports it the
  same way. The updated policy is a copy that keeps its index,
  position and lifetimes.
- **Packets.** ESP (`esp.rs`) and AH (`ah.rs`, mutable fields zeroed)
  in transport, tunnel and BEET modes for IPv4 and IPv6. AH over IPv6
  covers the extension headers in front of it as Linux `ah6.c` does:
  hop-by-hop and destination options with mutable data zeroed, routing
  headers (types 0, 2 and 4 alike) rotated to the final destination's
  order when Segments Left is not zero (`-EINVAL` past the address
  count), and on output a Home Address option swapped with the source.
  Transport-mode ESP/AH go after hop-by-hop, routing and leading
  destination options headers (`ip6_find_1stfragopt`). ESP runs on
  the crypto API names Linux builds: `seqiv(<aead>)` for
  `rfc4106`/`rfc4309`/`rfc4543`/`rfc7539esp`, and
  `echainiv|seqiv(authenc[esn](<auth>,<enc>))` for cipher + MAC pairs,
  allocated with `alloc_aead_sync` (no offload engine: the packet path
  cannot park a request). A suite with a null half (`ecb(cipher_null)`
  encryption, `digest_null` or no authentication) is put together in
  `algo.rs` from the API's `ecb(cipher_null)` skcipher (the `ecb`
  template over the `cipher_null` cipher) or another skcipher and the
  `digest_null` hash, since `authenc(digest_null,...)` has no
  known-answer vectors. ICV
  truncation, ESN, TFC padding (tunnel), ESP-in-UDP
  (RFC 3948) with keepalives and `XFRM_MSG_MAPPING`. An ESP SA's
  `XFRMA_ENCAP` is `UDP_ENCAP_ESPINUDP` or `TCP_ENCAP_ESPINTCP`, an AH
  SA has none (`-EINVAL`, `esp_init_state` / `ah_init_state`). Hooks: IPv4 local
  delivery (`input::local_deliver4`, after raw sockets), IPv4 forwarding
  (FWD check and `output::forward`), `nf_tx_filter_in` after
  POST_ROUTING (`output::local_out`, verdict `Stolen` when taken), IPv6
  `dispatch_l4` (`input::dispatch6`), and IPv6 UDP, ICMPv6 and TCP
  transmit (`output::local_out6` / `local_out`). Decapsulated packets
  re-enter IPv4/IPv6 receive with a per-CPU security path, which the
  inbound policy check reads. A raw socket gets a packet, an ICMPv6 message
  too, only if the inbound policy lets it in for that socket (`raw::lets_in4`,
  `raw::lets_in6`; `raw_rcv`, `rawv6_rcv`): its own policy if it has one that
  the packet matches, else the policies of the namespace. One that is not let in
  counts as dropped by the socket. A default action of block (`setdefault`)
  holds without any policy beside it. A forwarded IPv4 tunnel packet with DF
  that no longer fits gets ICMP fragmentation-needed.
- **ESP-in-TCP** (`espintcp.rs`, `espintcp.c`, RFC 8229). A kernel-TCP
  connection becomes a stream of 2-byte-length-prefixed messages with
  `espintcp::attach` (`TCP_ULP` `"espintcp"`); `detach` on close. The
  TCP receive path calls `espintcp::after_segment`, which drains the
  connection: IKE messages (zero non-ESP marker) queue for `recv` (one
  per call, marker included, `MSG_PEEK`, the full length for
  `MSG_TRUNC`, 0 after the peer's FIN; bounded by 128 KiB, beyond it
  `XfrmInError`), ESP messages enter xfrm input as from the peer with
  `TCP_ENCAP_ESPINTCP` and the peer's port as source port (NAT mapping
  events as for UDP; transport mode skips the inner checksum), a
  1-byte `0xff` keepalive is dropped, other messages of four bytes or
  less count `XfrmInHdrError`, and a length under 2 stops the parser
  with `EINVAL` reported once by `recv`. `send` frames one IKE message
  (`MSG_DONTWAIT` only, else `-EOPNOTSUPP`; over 65533 bytes
  `-EMSGSIZE`; a message TCP has not fully taken is kept and sent
  first, a new one meanwhile `-EAGAIN` / `-ENOBUFS`). Output of an SA
  with `TCP_ENCAP_ESPINTCP` goes over the attached connection from its
  source address and encapsulation source port to its destination and
  destination port (none: `XfrmOutStateProtoError`), the outer IP header
  not sent; it is dropped when the connection is not established or a
  message is pending (`-ECONNRESET` / `-ENOBUFS`), queued (up to 1000)
  while another sender holds the connection. `tcp::core::poll_state`
  and `readable` report an attached connection readable for its IKE
  queue, an error or end of stream, writable only with nothing pending.
  The `IKETCP` prefix is the key manager's, as in Linux.
- **IPComp** (`ipcomp.rs`, `xfrm_ipcomp.c`, `ipcomp.c`/`ipcomp6.c`,
  RFC 3173). `XFRMA_ALG_COMP` `deflate` (RFC 2394; threshold 90 bytes);
  `lzs` and `lzjh` are in the table without a compressor, as in Linux
  7.3, and NEWSA with them is `-ENOSYS`. A COMP SA is transport or
  tunnel mode (`-EINVAL` otherwise) without `XFRMA_ENCAP` (`-EINVAL`);
  ALLOCSPI hands it a CPI below 0x10000. Output compresses the payload
  (tunnel mode: the inner packet) behind a 4-byte header (next header,
  flags 0, CPI) when it is at least the threshold and shrinks by more
  than the header, and sends it unchanged otherwise (no IPComp header).
  Input decompresses into at most `IPCOMP_SCRATCH_SIZE` (65400) bytes;
  bad data, a stream past that bound or one that does not grow by the
  header is `XfrmInStateProtoError`, a header under 4 bytes
  `XfrmInHdrError`. A tunnel-mode COMP SA attaches the kernel's tunnel
  SA for its peer (`ipcomp_tunnel_attach`): `IPPROTO_IPIP` with the
  peer's IPv4 address as SPI, or `IPPROTO_IPV6` with an SPI from the
  per-address table (`xfrm6_tunnel_alloc_spi`), shared through
  `tunnel_users` and deleted with the last COMP SA using it. While a
  namespace has one, IPv4 and IPv6 packets over IPv4 (over IPv6) go to
  it (`xfrm_tunnel_rcv` / `xfrm6_tunnel_rcv`; none for the peer:
  `XfrmInNoStates`). Such a state is the kernel's (`xfrm_state_kern`):
  DELSA `-EPERM`, FLUSHSA skips it, UPDSA onto it `-EEXIST`, and the
  inbound check takes it for an optional template with a matching
  source address only. The compressor is `ipcomp::Compressor` (raw
  deflate from `miniz_oxide`, level 6, the dictionary flushed every
  2 KiB of input so a `windowBits` -11 inflater reads it) until an
  asynchronous compression API replaces it. No ICMP errors about COMP
  packets (`ipcomp4_err`: NARF has no `esp4_err` either).
- **xfrm interfaces** (`dev.rs`, `xfrm_interface_core.c`). rtnetlink
  link kind `xfrm` (`dev::XFRMI_LINK_OPS`): `IFLA_XFRM_LINK` (u32),
  `IFLA_XFRM_IF_ID` (u32), `IFLA_XFRM_COLLECT_METADATA` (flag); a short
  u32 or a flag with a payload is `-ERANGE`. Create needs a nonzero
  `if_id` unique in the namespace (`-EINVAL` / `-EEXIST`); a
  collect-metadata interface needs `link` and `if_id` zero and is one per
  namespace. Change sets a new `if_id` (`link` must be the same,
  collect-metadata cannot change). MTU 1500 by default, 68..65535; dumps
  carry `IFLA_LINK` = `link` and the three attributes. The SAs and
  policies are those of the creating namespace (`xi->net`), also after
  the interface moves to another one; either namespace going away
  deletes it. Transmit: `output::bundle` with the interface's `if_id`
  (`link` is the flow's output interface and binds the outer IPv4
  route); no bundle, or one whose first SA has another `if_id`, counts
  `tx_carrier_errors` and answers "host unreachable" / ICMPv6 "address
  unreachable"; an outer route back into the interface counts
  `collisions`; a packet over the bundle's MTU (`dev::state_mtu`, Linux
  `xfrm_state_mtu` per SA, capped by the interface MTU) answers
  fragmentation-needed (IPv4 with DF) or packet-too-big (IPv6 over
  1280); every refusal counts `tx_errors` + `tx_dropped`, a send the
  outer path drops `tx_errors` + `tx_aborted_errors`. Receive: after an
  SA decapsulates, the interface that is up with the SA's `if_id`, else
  the collect-metadata one, gets the packet, and the inbound policy
  check of a packet with a security path received on an interface uses
  its `if_id` (`input::policy_check_pkt` takes the receiving device); an
  SA failure after the lookup counts `rx_errors` + `rx_dropped`. An
  interface in another namespace than its SAs has the inbound check
  done in theirs, and the packet crosses without its security path.
  RX/TX packets and bytes are the interface's own
  (`iface::set_sw_netstats`). Neighbours resolve to the interface itself
  (`noarp_ha`). Deviations: the device is Ethernet-framed and reported
  as `ARPHRD_ETHER`, as a `wireguard` device is; no
  metadata dsts, so a collect-metadata interface receives but cannot
  transmit (Linux refuses a packet without `xfrm_md_info` the same way);
  no `IFLA_LINK_NETNSID`; no BPF kfuncs (`xfrm_interface_bpf.c`, needs
  SCHED_CLS programs); no ICMP errors about outer packets (`xfrmi4_err`); `link`
  does not bind an IPv6 outer route; ICMPv6 errors reach only a local
  sender through `lo`.
- **Sockets.** `NETLINK_XFRM` (protocol 6) sockets live in
  `userspace/src/socket/xfrm.rs`; `netlink::answer` answers one request, and a
  listing of SAs or policies is made as it is read, the newest first
  (`xfrm_state_walk`, `xfrm_policy_walk`). `sock::user_policy` is
  `xfrm_user_policy`: the netlink key manager compiles
  `IP_XFRM_POLICY`/`IPV6_XFRM_POLICY` (an `xfrm_userpolicy_info` and
  templates), then PF_KEY's `key::compile_policy` compiles
  `IP_IPSEC_POLICY`/`IPV6_IPSEC_POLICY` (an `sadb_x_policy` with
  `sadb_x_ipsecrequest`s); the first to succeed sets the socket policy,
  else the last error stands (so a malformed `IP_XFRM_POLICY` is
  `-EOPNOTSUPP`, as on Linux with both built in). The table of these
  sockets has the innermost lock: a packet copies the sockets it may belong
  to, and asks each for its binding (`XfrmSock::xfrm_binding`), or lets go of
  the last reference to one, after the table is unlocked. It takes references
  only to sockets of its namespace, protocol (`XfrmSock::xfrm_proto`) and port,
  which the table is ordered by; whoever implements `XfrmSock` says when a socket's
  port changes (`sock::port_changed`) and when it closes (`sock::forget`). So
  the segments of a closing TCP socket keep no other socket. Only UDP sockets
  have a binding: a policy on a TCP, raw or ping socket is stored and does not
  apply to its packets, unlike on Linux. `UDP_ENCAP` takes 0,
  `UDP_ENCAP_ESPINUDP` and `UDP_ENCAP_L2TPINUDP`, and `getsockopt`
  reports it. `/proc/net/xfrm_stat` shows the namespace's `Mib`
  counters (Linux 7.3's 32, through `XfrmInIptfsError` and
  `XfrmOutNoQueueSpace`).
- **PF_KEY v2.** `net/src/key/` is `net/key/af_key.c` (RFC 2367 with
  the KAME `SADB_X_*` extensions) over the same SAD and SPD.
  `key::PfkeySock::create(ns, rcvbuf, sndbuf)` is a socket past
  `pfkey_create`'s checks (the socket layer enforces `CAP_NET_ADMIN`,
  `SOCK_RAW` and `PF_KEY_V2`); `sendmsg(data, flags)` takes one
  message: a bad base header fails the call (`-EINVAL` / `-EMSGSIZE`),
  any later error is returned as a header-only reply with
  `sadb_msg_errno`, and the call succeeds. `recv(buf, flags)` returns
  (copied, length) or `-EAGAIN`; `readiness()` / `poll_mask()` / `inq()`
  serve poll, `set_bufs` follows `SO_RCVBUF`/`SO_SNDBUF`, `release()`
  leaves the table and zeroes what was queued. Every `SADB_*` and
  `SADB_X_*` type is handled with Linux's extension checks and errnos
  (GETSPI, UPDATE, ADD, DELETE, GET, ACQUIRE, REGISTER, EXPIRE, FLUSH,
  DUMP, X_PROMISC, X_SPDADD/UPDATE/SETIDX/DELETE/GET/DELETE2/DUMP/FLUSH,
  X_MIGRATE as with `CONFIG_NET_KEY_MIGRATE`), with the `pfkey_broadcast`
  delivery modes, `ENOBUFS` at the receive buffer and dumps that pause
  at two thirds of it. PF_KEY sees main-type policies only: its SPD
  messages act on `XFRM_POLICY_TYPE_MAIN`, and sub-policy changes and
  flushes are not reported to it. PF_KEY is the second key manager:
  every SA and policy change, flush, expire, ACQUIRE (`km_query`,
  success if either delivers), NAT-T mapping change (`km_new_mapping`,
  only if netlink delivered none) and MIGRATE (`km_migrate`) made
  through either interface reaches both. Algorithms are the
  `aalg_list`/`ealg_list`/`calg_list` PF_KEY ids (`key::algs`), probed
  against `narf_crypto::api` at `SADB_REGISTER`; AEADs are not
  nameable, as on Linux.
- **Device offload** (`device.rs`, `xfrm_device.c`, `esp4_offload.c`).
  `NETIF_F_HW_ESP{,_BIT}` (50), `NETIF_F_HW_ESP_TX_CSUM{,_BIT}` (51) and
  `NETIF_F_GSO_ESP{,_BIT}` (31) are driver feature bits
  (`iface::set_hw_features`; ethtool's `esp-hw-offload` names them). A
  driver implements `XfrmDevOps` (`state_add(x, xso) -> Result<handle,
  errno>`, `state_delete`, `state_free`, `offload_ok`, `has_advance_esn` /
  `state_advance_esn`, `state_update_stats`, `has_policy_ops` /
  `policy_add` / `policy_delete` / `policy_free`) and installs it with
  `set_xfrmdev_ops(name, ops)` before it advertises `NETIF_F_HW_ESP`
  (`clear_xfrmdev_ops` first deletes what is bound; `xfrmdev_ops(uid)`).
  `XFRMA_OFFLOAD_DEV` (`UserOffload`, `struct xfrm_user_offload`) on
  NEWSA/UPDSA calls `state_add` after Linux's checks and errnos (unknown
  flags, `XFRM_OFFLOAD_INBOUND` against `XFRMA_SA_DIR`, inbound with an
  `if_id`, TFC padding: `-EINVAL`; an unknown ifindex: the route to the
  peer picks the device; no route or no ops: crypto offload stays in
  software, packet offload is `-EINVAL`; ESN without `advance_esn` or a
  protocol other than ESP: `-EINVAL`; the driver's `-EOPNOTSUPP` leaves
  crypto offload in software, any other errno fails). The binding
  (`DevOffload`, `XfrmState::offload()`) is echoed in GETSA, dumps and
  notifications. NEWPOLICY takes `XFRM_OFFLOAD_PACKET` only
  (`policy_add`; `-EINVAL` otherwise, for an unknown ifindex or without
  policy ops); packet-offload policies are looked up first and select
  only packet-offload SAs on their device. A refused, replaced, deleted
  or flushed SA or policy leaves the device (`state_delete` then
  `state_free`). Transmit: an SA whose route leaves through its device
  (`offload_ok`: one SA in the bundle, ESP, not ESP-in-TCP nor IPv6
  ESP-in-UDP, within `xfrm_state_mtu`, IPv4 without options or IPv6
  without extension headers, the driver's `offload_ok`) hands the driver
  the ESP packet with its payload in the clear, the IV set to the 64-bit
  sequence number and an empty ICV, and `TxMeta::xfrm` (`XfrmTxOffload`,
  12 bytes: the bound device's `DevUid::raw`, the driver's `u32` handle, the ESP offset
  from the network header, next header and offload type; `seq(frame)`
  reads `xo->seq` back from the IV). Otherwise the stack encrypts.
  `validate_xmit(dev, frame, xo)` (`validate_xmit_xfrm`) encrypts a
  crypto-offload frame in software when it reaches another device or one
  with `esp-hw-offload` off, and drops a packet-offload frame on another
  device. Packet offload: the stack routes the clear packet through the
  SA's device towards its peer; with no way through the device it is
  `XfrmOutError`. Receive: the driver delivers a frame it processed
  inside `netif_receive_xfrm(XfrmRxOffload { state, status }, deliver)`
  (`CRYPTO_DONE` with `CRYPTO_SUCCESS` or the `CRYPTO_*_AUTH_FAILED` /
  `CRYPTO_INVALID_*` bits). xfrm input checks the SA (dead:
  `XfrmInStateInvalid`), the status (an authentication failure counts
  `integrity_failed` and `XfrmInStateProtoError`; an invalid protocol
  `XfrmInStateProtoError`; anything else `XfrmInBufferError`), the replay
  window and lifetimes, and strips the ESP framing without the AEAD. A
  verdict naming an SA of another SPI, address, namespace or receiving
  device is discarded (the packet is then treated as ciphertext). A
  packet-offload verdict passes the inbound policy check
  (`__xfrm_policy_check2`). `NETDEV_DOWN` of a device with
  `NETIF_F_HW_ESP` and `NETDEV_UNREGISTER` delete its SAs and policies
  (`xfrm_dev_state_flush` / `xfrm_dev_policy_flush`); `NETDEV_REGISTER` /
  `NETDEV_FEAT_CHANGE` refuse `NETIF_F_HW_ESP` without ops and
  `NETIF_F_HW_ESP_TX_CSUM` without `NETIF_F_HW_ESP`. Packet-offload SAs
  take their lifetime counters from `state_update_stats` (GETSA, dumps,
  the timer, `/proc/net/xfrm_stat`). An ACQUIRE through a packet-offload
  policy gives the device the larval state (`XFRM_DEV_OFFLOAD_FLAG_ACQ`)
  and names the device. MIGRATE and MIGRATE_STATE take
  `XFRMA_OFFLOAD_DEV` for the new SAs; MIGRATE_STATE otherwise inherits
  the old SA's binding unless `XFRM_MIGRATE_STATE_CLEAR_OFFLOAD`, and its
  notification reports the request. Loadable modules cannot install
  `XfrmDevOps`, so their frames take the software path. LINUX-GAP: the
  receive verdict travels per CPU around the synchronous delivery, not in
  the skb, so RPS steering to another CPU loses it (the packet then fails
  its ICV check); no `NETIF_F_GSO_ESP` segmentation (an offload frame is
  never segmented or fragmented); packet offload of a tunnel whose outer
  family differs from the packet's is `XfrmOutError`.
- **Not yet:** bundle caching,
  TCP MSS reduction for transforms, and the `replay_maxage` timer event
  (`XFRM_AE_CE`; the `replay_maxdiff` event `XFRM_AE_CR` is sent).
  NARF has no IPv6
  forwarding path, so there is no IPv6 FWD policy check. PF_KEY has no
  `/proc/net/pfkey`, ignores `SADB_X_EXT_SEC_CTX` past its length
  check (no LSM), and its ACQUIRE carries the xfrm state's sequence
  number rather than a separate PF_KEY counter.

Kernel tests: `net/ipsec` (`net/src/xfrm/tests.rs`, `net/src/key/tests.rs`),
`net/ipsec/ipcomp` (`net/src/xfrm/ipcomp_tests.rs`, vector from
`vectors_ipcomp.py`), `net/ipsec/espintcp` (`net/src/xfrm/espintcp_tests.rs`),
`net/ipsec/offload` (`net/src/xfrm/offload_tests.rs`, a model AES-GCM NIC).

### 3.6d Memory of socket buffers (`sk_mem`, Linux `__sk_mem_raise_allocated`)

`sk_mem::ProtoMem` is the memory of one protocol: `TCP_MEM` and `UDP_MEM` count
the pages that the sockets of all namespaces hold against the three limits of
`net.ipv4.tcp_mem` and `udp_mem` (`narf_lib::sysctl::ipv4::init_memory_limits`
sets Linux's shares of the memory free at boot). An `SkMem` is what one socket
holds. `hold(total, Want)` takes the pages that `total` bytes need, or refuses
as `__sk_mem_raise_allocated` does; `hold_anyway` passes every limit;
`release_to` and a drop give back. The same pages are charged to the
`narf_memory::SockMemcg` of the socket: `memory.max` refuses them to a send, and
what has arrived is charged past it (`gfp_memcg_charge`). A CPU gathers `net.core.mem_pcpu_rsv`
pages before it changes the count, and `SockMemcg` has a stock for each CPU, so
a packet writes nothing that CPUs share.

`UdpRmem` is the receive queue of a UDP socket: `queue(size, rcvbuf, ipv6)` is
`__udp_enqueue_schedule_skb`, and what it refuses is counted for its namespace
(`mib_in`: `RcvbufErrors`, `MemErrors`), under UDP or, with `ipv6`, UDPv6: that
goes by the datagram, not by the family of the socket. ICMP and raw sockets have `SO_RCVBUF`
alone, as `ping_prot` and `raw_prot`.

`udp_rx` is `udp_rcv` of IPv4 and what both families share of it. The checksum of a datagram of
up to 76 bytes (`CHECKSUM_BREAK`) is looked at as it arrives. A longer one goes on with what is
known of its checksum, `RxIpMeta::sum`: `UdpSum::Right`, or `UdpSum::Unknown` with the sum of
its headers. The socket layer queues it so and charges it to `SO_RCVBUF`; `UdpSum::is_right`
looks at the rest when a program reads it. Before that it is looked at for a tunnel, a socket of
the kernel, a socket with a filter, and for a datagram whose port nobody has. A wrong one counts
in `InCsumErrors` and `InErrors` of its family (`checksum_is_wrong`), one shorter than it says
in `InErrors`. `udp_rx::mib_in` has the counters of UDP over IPv4 for each namespace:
`InDatagrams` when a program reads or a tunnel takes one, `OutDatagrams`, `NoPorts`, and
`IgnoredMulti` for one to many that nobody wants. The sender of a right datagram for this host
alone, to a port that nobody has, is told with an ICMP Port Unreachable
(`ip_unknown::unreachable`).

A TCP connection (`tcp::mem`) holds pages for the storage of its two buffers. A
send without memory queues what fits, and up to `tcp_wmem[0]` in any case; a
writer that got nothing tries again after an ACK or at most 200 ms
(`Tcb::mem_wait_deadline_cycles`). An arriving segment without memory, or without
room in `sk_rcvbuf`, costs the out-of-order data after it and is then dropped
with an ACK that closes the window, unless there is nothing at all to read.
`tcp::core::set_memcg` names the cgroup:
that of the socket which connected or listened, and for an accepted one that of
the task that accepts it, with what it holds by then. A closed connection past
`net.ipv4.tcp_max_orphans`, or with data past `tcp_mem[2]`, is reset. A loopback
stream of `narf-userspace` holds its pages for the end that reads it.

### 3.6e Memory of what a program has the network keep (`obj_memory`)

What Linux allocates with `GFP_KERNEL_ACCOUNT` or from a `SLAB_ACCOUNT` cache is
charged to the memory cgroup of the task that asks for it, with an `ObjMemory`
in the object. It is taken before any lock of a packet path, given back when the
object goes, whoever removes it, and a refusal is Linux's errno.

| Object | Charged | Refusal |
| --- | --- | --- |
| IPv4 and IPv6 address, with its prefix route | yes | `ENOBUFS` |
| IPv4 route, IPv6 route, rule | yes | `ENOBUFS`, `ENOMEM`, `ENOMEM` |
| next hop object, with the members of a group | yes (Linux does not) | `ENOMEM` |
| device made by a program, with its counters | yes | `ENOMEM` |
| network namespace with its `lo` (`NETWORK_NAMESPACE_MEMORY`, by the caller of `create_network_namespace`) | yes | `ENOMEM` |
| nftables table, chain, rule, set, element | yes | `ENOMEM` |
| list of next hops of an IPv4 route (`fib_info`), neighbour, conntrack entry, xfrm state and policy, qdisc, class and filter, bridge `fdb`/`mdb`, vxlan `fdb`, WireGuard peer | no, as in Linux | their own limits |
| what the kernel makes itself: address or route from an advertisement, device of a driver | no | |

### 3.7a TCP sysctls (`narf_lib::sysctl::tcp`)

`net.ipv4.tcp_*` and `somaxconn`, `txrehash`, `txq_reselection_ms`,
`tstamp_allow_data` and `bypass_prot_mem` of `net.core` have a value for each network
namespace (`struct netns_ipv4`, `struct netns_core`). A connection chooses the transmit
queue of its device again after `txq_reselection_ms` (`TxBinding`), and what a socket
holds that began with `bypass_prot_mem` counts for its memory cgroup alone (`SkMem`).
`narf_lib::sysctl::tcp::of(net_ns_id)` gives those of one, and
a connection keeps them as `Tcb::ctl`, so that a segment takes no lock to read one:
what a namespace changes holds for its connections at once, save what a connection
takes when it begins (`tcp::tunables::init_sock`: the bounds of its timeout,
reordering, buffers, congestion control). A new namespace has Linux's defaults
(`tcp_sk_init`), but the buffer sizes and the congestion control of the initial one.
`tcp_mem` and `tcp_max_orphans` are one for the machine
(`narf_lib::sysctl::ipv4`). `tcp_fack`, `tcp_adv_win_scale` and `tcp_low_latency` are there and change
nothing, as in Linux; `tcp_early_demux` is as well, since a segment's connection is
looked up once either way. `tcp_ecn` is kept, and connections do without ECN.
Of the other keys of `net.core` the network namespaces but the initial one have `rmem_max`,
`wmem_max`, `rmem_default` and `wmem_default`, to read (0444), and none of those of Linux's
`net_core_table`.

`narf_lib::sysctl::ipv4::init_memory_limits(free, all)` sets what goes by the memory
of the machine as `tcp_init` does. Linux's table of established connections has a
bucket for each 128 KiB, rounded up to a power of two, from 512 to 524288;
`tcp_max_syn_backlog` is a 128th of that and at least 128, `tcp_max_tw_buckets` and
`tcp_max_orphans` are half of it. `tcp_rmem[2]` (at least 128 KiB, at most 32 MiB) and `tcp_wmem[2]` (64 KiB to
4 MiB) are a 128th of the free memory. There is no such table here:
`tcp_ehash_entries` and `tcp_child_ehash_entries` are the size that the limits of a
namespace go by.

### 3.7 In-kernel TCP socket calls and errno (`tcp_stack`)

The kernel-TCP socket paths (`SocketState::InetWired` and
`SocketState::Inet6Wired`) call the
errno-returning entry points below. Errors are positive Linux errnos from
`narf_lib::errno`; each call returns what Linux returns for the same state.
All are non-blocking: where Linux would sleep, they return `EAGAIN` and the
socket layer parks the task.

```rust
pub fn connect_errno_in(ns: u64, addr: [u8; 4], port: u16) -> Result<u32, i32>;
pub fn connect6_errno_in(ns: u64, addr: [u8; 16], port: u16) -> Result<u32, i32>;
pub fn listen6_in(ns: u64, addr: [u8; 16], port: u16, backlog: usize) -> Result<u32, ()>;
pub fn listen6_on_in(ns: u64, addr: [u8; 16], port: u16, backlog: usize, oif: u32) -> Result<u32, ()>;
pub fn listen_inet6_in(ns: u64, addr: [u8; 16], port: u16, backlog: usize,
                       oif: u32, v6only: bool) -> Result<u32, ()>;
pub fn bound_device(id: u32) -> u32;
pub fn set_bound_device(id: u32, oif: u32);
pub fn send_errno(id: u32, buf: &[u8]) -> Result<usize, i32>;
pub fn send_errno_more(id: u32, buf: &[u8], more: bool) -> Result<usize, i32>; // MSG_MORE
// `tcp_push_pending_frames`, after TCP_NODELAY or TCP_CORK, and `tcp_splice_eof`.
pub fn push_pending(id: u32);
// `tcp_sendmsg_locked`'s `sockc`: `tcp_tx_timestamp` keys on the last byte.
pub fn send_errno_sockc(id: u32, buf: &[u8], more: bool,
                        tstamp: Option<(&Arc<SockTstamp>, &Sockcm)>) -> Result<usize, i32>;
pub fn recv_errno(id: u32, buf: &mut [u8]) -> Result<usize, i32>; // Ok(0) = EOF
pub fn recv_peek_errno(id: u32, buf: &mut [u8]) -> Result<usize, i32>;
// The last copied segment's (skb->tstamp, hwtstamp) for `tcp_recv_timestamp`.
pub fn recv_errno_tstamp(id: u32, buf: &mut [u8], peek: bool)
    -> Result<(usize, Option<(i64, Option<u64>)>), i32>;
pub fn tskey_base(id: u32) -> Option<TcpTskeyBase>; // SOF_TIMESTAMPING_OPT_ID
pub fn set_rx_tstamp(id: u32, on: bool); // keep segments' receive stamps
pub fn readable(id: u32) -> bool; // recv would not return EAGAIN
pub fn writable(id: u32) -> bool; // send would not return EAGAIN
pub fn shutdown_errno(id: u32, how: Shutdown) -> Result<(), i32>;
pub fn close_linger(id: u32, zero_linger: bool) -> Result<(), ()>;
pub enum TcpQueueIoctl { Inq, Outq, OutqNsd }
pub fn queue_ioctl(id: u32, which: TcpQueueIoctl) -> Result<u32, i32>;
pub fn take_sock_error(id: u32) -> i32;  // getsockopt(SO_ERROR); 0 = none
pub fn release(id: u32);                 // socket closed: forget the TCB id
// `dif`: the device the error arrived on, 0 if that is not known.
pub fn signal_icmp_error_in(ns, dif: u32, local, lport, remote, rport,
                            icmp_type: u8, icmp_code: u8, seq: u32);
```

`TxMeta::more` is the ordered-burst doorbell hint (Linux
`netdev_xmit_more()` semantics): `true` permits a driver to defer its hardware
queue notification because another frame follows immediately; `false` is a
flush boundary. Drivers must force a notification before their software ring
fills, so an interrupted producer cannot strand descriptors indefinitely.

The legacy `connect_in` / `send` / `recv` / `shutdown` (`Result<_, ()>`)
remain for in-kernel callers that do not report errors.

`tcp::window::select` picks the window of every segment that is sent, as
`tcp_select_window` does. It is the free part of the receive buffer, at most
`TCP_WINDOW_CLAMP` and what the window scale can say, and grows by two segments, or
twice the size of a large one, with each that arrives (`rcv_ssthresh`,
`tcp_grow_window`), down to four segments while TCP is short of memory. Less than a
segment, or than a sixteenth of the buffer, is offered as 0. What was offered is not
taken back, by a smaller `SO_RCVBUF` neither, unless `net.ipv4.tcp_shrink_window` is 1
and the window has a scale, or there was no memory for the segment that is answered:
that ACK closes the window. `TCPFromZeroWindowAdv`, `TCPToZeroWindowAdv` and
`TCPWantZeroWindowAdv` count these. A `recv` that lets the window become at least twice
what is left of it sends an ACK at once (`__tcp_cleanup_rbuf`), so a sender is not left
waiting for its persist timer after userspace has drained a full buffer.
A SYN and a SYN-ACK offer the whole segments that the buffer has room for, up to 65535
bytes (`tcp_select_initial_window`), segments without timestamps if the peer has these in
its SYN, and the window scale is enough for the largest buffer that the connection may
get, or for `TCP_WINDOW_CLAMP`, `RTAX_WINDOW` or a set `SO_RCVBUF` if that is less.
`net.ipv4.tcp_workaround_signed_windows` bounds them,
and every window without a scale, to 32767. A connection that has opened never offers more
than its buffer less a segment and less the part that `net.ipv4.tcp_app_win` keeps for what
the application has not read (`tcp_init_buffer_space`), until its buffer grows with the
traffic.

Timestamps (`tcp::tstamp`): the segment holding a request's key carries it
on every transmission (`tcp_fragment_tstamp` / `tcp_gso_tstamp` keep it with
its byte; keys one segment holds merge into the newest), the cumulative ACK
past the key ends it with `SCM_TSTAMP_ACK` when asked (the segment's payload
as the report's bytes), and every queued segment keeps its arrival and
hardware stamps until read.

`recv_peek_errno` is `MSG_PEEK`: it copies the current in-order receive
prefix without consuming it or sending a window update. `queue_ioctl` supplies
the kernel-TCP values for `SIOCINQ`/`FIONREAD` (queued readable bytes),
`SIOCOUTQ` (queued but unacknowledged bytes), and `SIOCOUTQNSD` (queued but
not-yet-sent bytes); listeners receive `EINVAL`. User-set `SO_SNDBUF` and
`SO_RCVBUF` constrain the respective TCB queue limits (the receive queue uses
the advertised-window share of the doubled Linux-visible value).

`close_linger(id, true)` is `SO_LINGER { .l_onoff = 1, .l_linger = 0 }` and
aborts an active connection with an RST (`TCPAbortOnData`). A regular close with
unread received data also resets (`TCPAbortOnClose`), rather than presenting a clean
FIN. A listener, or a connect that has not succeeded, is gone without a word. Otherwise
the connection goes on by itself, and once its FIN is acknowledged it waits for the
peer's (`tcp::fin_wait`): for `tcp_fin_timeout` (60 seconds), or what `TCP_LINGER2`
says, and at least three and a half retransmission timeouts. Past a minute it waits for
the first part of that with its socket's memory. A negative `TCP_LINGER2` resets it
instead (`TCPAbortOnLinger`).
Data that nobody will read is answered with a reset, and ends the connection
(RFC 1122 §4.2.2.13, `TCPAbortOnData`): in FIN-WAIT-1 and FIN-WAIT-2 after a close or
`shutdown(SHUT_RD)`, and past the peer's FIN in any state.

The core functions remain non-blocking. The userspace socket layer implements
blocking stream `send`/`write` and `MSG_WAITALL` as a re-executed wait loop:
it preserves the partial byte count and the `SO_SNDTIMEO`/`SO_RCVTIMEO`
deadline across each readiness park, returning a partial count after progress
when a signal or timeout ends the loop.

The opt-in software GRO path coalesces contiguous Ethernet/IPv4 or IPv6/TCP
data while the merged packet stays under 64 KiB from its network header and
flushes at a driver's RX-poll completion. Any TCP option layout is eligible
when every segment carries the same option bytes; control, urgent,
fragmented, out-of-order, or non-IP traffic bypasses GRO.

TCP socket buffers start with `tcp_rmem[1]` and `tcp_wmem[1]` (`tcp_init_sock`), the
send buffer has room for the first window at least once the connection is open
(`tcp_init_buffer_space`), and both autotune as Linux does. Receive:
`tcp_rcv_space_adjust`/`tcp_rcvbuf_grow` run on every read; once per receiver
round trip (estimated by `tcp_rcv_rtt_measure_ts` and `tcp_rcv_rtt_measure`)
a reader that consumed more than in the previous round has its window limit
raised to twice that amount plus slow-start headroom, up to half of
`net.ipv4.tcp_rmem[2]` and the negotiated window scale. Send:
`tcp_sndbuf_expand` raises a full send buffer to twice the congestion window,
up to `net.ipv4.tcp_wmem[2]`, unless TCP is short of memory
(`tcp_should_expand_sndbuf`). `SO_RCVBUF`/`SO_SNDBUF` lock the respective
buffer, and `net.ipv4.tcp_moderate_rcvbuf=0` disables receive growth. Where the round
trip is below `net.ipv4.tcp_rcvbuf_low_rtt` microseconds, 1000, it grows by less
(`tcp_rcvbuf_grow`). A receive
limit never shrinks, a send limit only for want of memory
(`sk_stream_moderate_sndbuf`). `tcp_info.rcv_space` reports the current receive limit.
`SO_RCVLOWAT` (`tcp::core::set_rcvlowat`) raises the receive limit to what the reader
waits for, unless `SO_RCVBUF` set it (`tcp_set_rcvlowat`). `PollState::rcv_full` says
that no more comes before something is read, which ends a wait for `SO_RCVLOWAT`
(`tcp_epollin_ready`).

#### IP headers of TCP segments (`tcp::ip_fields`)

`IpFields` is what a socket says for the IP headers of its segments: `IP_TTL`,
`IP_TOS`, `IP_MTU_DISCOVER`, and over IPv6 `IPV6_UNICAST_HOPS`, `IPV6_TCLASS` and
the flow label of the address that it was connected to (`IPV6_FLOWINFO_SEND`).
`ConnectOptions::ip` has it for the SYN, `tcp::core::set_ip_fields` for every
segment after a `setsockopt`, and a child takes that of its listener, SYN-ACK
included. An IPv4 connection of an AF_INET6 socket goes by the options of IPv4.
IPv4 segments are numbered one after another from a random start (`inet_id`), one
number for each segment that the device makes of a large one, and only
`IP_PMTUDISC_DO` and `IP_PMTUDISC_WANT` set DF. The SYN-ACK of a
listener has DF and no number.

#### Extension headers of TCP segments (`tcp::ext_headers`)

The extension headers of an AF_INET6 socket (`ipv6::tx_headers::TxHeaders`) are in every
segment of its connection, SYN and FIN included, and take the place of data in it
(`icsk_ext_hdr_len`). `connect6_start_with` has them for the SYN, `ext_headers::set` for the
segments after a `setsockopt` (`ipv6_update_options`), and a listener's are those of its
SYN-ACKs and of the connections that it accepts (`tcp_v6_syn_recv_sock`); `ext_headers::of`
gives them to the socket that accept(2) makes. With a routing header the segments are routed
to the node that it names first, and the checksum is for the peer. A device neither computes
the checksum nor cuts super-frames for such a connection. A reset that answers a segment, and
an ACK that a request or TIME-WAIT sends, have none and go straight to the peer. An
IPv4 connection of such a socket has less data in a segment and sends no header, as in Linux.
An accepted connection counts headers that are set on it later, which Linux does not: its full
segments would be longer than the way takes. Between two sockets of the host
`OwnHeaders { ip, extension }` is what each side's segments have: the extension headers count
in the MSS and in the octets of `/proc/net/snmp6`, and go through the checks of a packet that
arrives (`ipv6::exthdrs::reaches_tcp`).

Each connection has a transmit hash, a random number (`net/src/tcp/txhash.rs`,
`sk_txhash`). A SYN-ACK and its connection have the same one, a SYN cookie is its own,
and TIME-WAIT keeps that of the connection. Over IPv6 a segment that names no flow label
gets one of the hash if `IPV6_AUTOFLOWLABEL` or `net.ipv6.auto_flowlabels` wants it
(`ipv6::flowlabel::make`), with the highest bit set under `net.ipv6.flowlabel_state_ranges`.
With `net.ipv6.fib_multipath_hash_policy` 0 the hash also picks one of several equal
routes (`Flow6::mp_hash`). A timeout that does not end the connection changes the hash
and looks the route up again, unless `SO_TXREHASH` is 0; `tcpi_rehash` and
`TcpTimeoutRehash` count that. A peer that sends old data again with another flow label
has not got the ACKs, so they go another way too (`TcpDuplicateDataRehash`).
The hash also picks the transmit queue of a connection among those that the device has for
its priority (`xps::netdev_pick_tx`, `skb_tx_hash`), or among those that XPS names. The
connection keeps the queue (`Tcb::tx_bind`, `sk_tx_queue_mapping`) until its hash is another
one, or XPS may name another queue for this CPU, and nothing of it is in the device or
unacknowledged (`tcp::core::may_change_queue`, `skb->ooo_okay`): so no segment overtakes one
on another queue. After `net.core.txq_reselection_ms` it chooses again whatever is on its way. Answers without a socket go by the hash too. A driver without a
transmit-queue contract chooses by addresses and ports.

What no socket sends has DF, no number and the default TTL or hop limit: a reset
that answers a segment, with the segment's type of service or traffic class; an ACK
for a request in the SYN queue, with the same; and an ACK in TIME-WAIT, with that of
the connection. The ECN bits are left out of all three (`tcp_v4_send_reset`,
`tcp_v4_reqsk_send_ack`, `tcp_v4_timewait_ack`, `tcp_v6_send_response`).
With `net.ipv4.tcp_reflect_tos`, which each network namespace has for itself
(`ip_sysctl`), the SYN-ACK and the child have the type of service or traffic class
of the SYN, and so has the socket that accept(2) makes. With
`net.ipv4.tcp_fwmark_accept`, also one for each namespace, these have the mark of the
SYN if the listener has none (`inet_request_mark`): `Arrived::mark`, which is what the
netfilter hooks left of it, or for a connection within the host `SO_MARK` of the client.

`handle_segment_from` and `handle_segment6_from` take with a segment how it arrived
(`Arrived`: device, TTL or hop limit, type of service or traffic class, mark). A listener
or connection with `IP_MINTTL` or `IPV6_MINHOPCOUNT` drops one with less and counts
it as `TCPMinTTLDrop`, as well as an ICMP error: over IPv4 by the TTL that the quoted
header has left, over IPv6 by the hop limit of the error. A request and TIME-WAIT ask
for nothing. A connection within the host has no segments: there the TTL counts at
the connect, which ends with `ETIMEDOUT`.

An ICMP error about a segment that is on its way (`tcp::icmp_error::worth`) ends a
handshake; that of a connection that a listener has not opened yet only if it is a hard
one (`tcp_req_err`). An open connection goes on: with `IP_RECVERR`, over IPv6
`IPV6_RECVERR`, its socket has the error as `sk_err` at once, else `SO_ERROR` and a
timeout say it. TIME-WAIT hears of none.

Where no socket says a TTL it is `net.ipv4.ip_default_ttl` (1 to 255), for every packet
over IPv4 that a namespace sends: each has its own, a new one 64
(`ip_sysctl::default_ttl`). `/proc/net/snmp` shows it as `DefaultTTL`.
`net.ipv4.route.min_adv_mss` of the namespace is the least MSS that a connection offers over IPv4
(`ip_pmtu::default_advmss`).

#### Path MTUs of IPv4 (`ip_pmtu`)

"Fragmentation needed" about a packet that a socket of the namespace sent sets the MTU
of the way to its destination for `net.ipv4.route.mtu_expires` seconds
(`ip_pmtu::update`, `__ip_rt_update_pmtu`), unless it is not less than before. Below
`net.ipv4.route.min_pmtu` that value or the MTU so far is taken, whichever is less, and
it is locked: it does not change until it expires, and `IP_PMTUDISC_WANT` sets no DF
towards that destination. `net.ipv4.ip_no_pmtu_disc` says what the error is worth
(`ip_pmtu::told`, `icmp_unreach`): with 0 its MTU, with 1 an MTU of 0, with 2 nothing,
with 3 its MTU for TCP alone. The three files are per network namespace. The table has
the bounds of the one of IPv6 (`ipv6::exception`).

`ip_output::fragsize` goes by it for `IP_PMTUDISC_{DONT,WANT,DO}`, and by the device for
the others; sockets with `IP_PMTUDISC_{INTERFACE,OMIT}` teach it nothing. A TCP connection
takes the MTU of its device and of the way over either version of IP
(`tcp::pmtu::mtu`, `tcp_sync_mss`): from the table when it begins and before it sends
after the table changed (`ip_pmtu::generation`), and from an error about a segment on its
way, after which it sends again what was longer (`tcp::pmtu::fragmentation_needed`,
`tcp_v4_mtu_reduced`), but not with `IP_PMTUDISC_{DONT,INTERFACE,OMIT}`.
`RTM_GETROUTE` shows such a destination as a cloned route with `RTAX_MTU`, `RTAX_LOCK`
and the time that is left, in an answer and in a dump (`fib_dump_info_fnhe`).

### Transmit backpressure (`txq`)

`txq::TxBackpressure` is the driver contract (documented in
`drivers/net/specification/spec.md` §3); `iface::set_tx_backpressure`
installs it and `NetIfaceSnapshot::tx_backpressure` exposes it to the stack.
On such an egress `tcp::core::pump_send` sends one segment at a time:

- One caller owns a connection's transmit (`Tcb::xmit_owner`); a concurrent
  or nested caller sets `xmit_again` and the owner runs once more.
- Before a data segment is taken, `tcp_small_queue_check` is applied:
  the connection's bytes still in the device (`txq::TxAccount`, charged to
  each owned frame and returned when the frame is destroyed) may not exceed
  `txq::tsq_limit` — the larger of two segments and about 1 ms at the pacing
  rate, capped by `net.ipv4.tcp_limit_output_bytes` (4 MiB) — unless at most
  one segment is outstanding.
- A short write waits for the completion of what the connection has in the device,
  and goes with the next ones (`tcp::rate::autocorks`, `net.ipv4.tcp_autocorking`,
  counted as `TCPAutoCorking`).
- The segment is marked sent and offered with `try_xmit`. `Err(Busy)` undoes
  the mark: `snd_nxt` and the send-buffer offset return to the segment's
  start, nothing enters the retransmit queue, no timer is armed and the
  acknowledgement it carried stays owed. The connection registers on its
  queue (`TxQueue::wait`) and stops. `Err(Dropped)` undoes the mark as well
  and enters CWR; the next ACK sends the segment, or with nothing in flight
  the probe timer.
- `TxQueue::run_wakeups` resumes waiters once per wake (`tcp::core::tx_resume`).
  A connection that has waited `TX_WAIT_PROBE_NS` (10 ms) without a wake
  offers its segment again from the TCP timer tick.
- The sender never re-offers in a loop: the queue's stopped flag is read
  before a segment is marked or a frame built, one immediate re-offer is
  allowed after a refusal (for a wake that raced it), and after that the
  connection parks whatever the flag says. A binding whose queue object the
  driver has replaced is dropped and made again from the next frame.
- `txq::stats` counts, and one line per second at most reports, a connection
  refused 64 times in a row, a connection waiting a second for its queue, a
  queue stopped for a second, and a frame copied because its pool was empty.

A stopped queue is not offered the segment at all
(`netif_xmit_frozen_or_stopped`): the stack answers `Busy` itself.

Every send carries the skb fields queue selection and the qdisc read,
`iface::TxSkbInfo { priority, rx_queue, edt_ns }`
(`NetIfaceSnapshot::xmit_meta_info`
/ `xmit_frame_info`; the plain `xmit*` calls pass the default). A device
whose `ndo_start_xmit` reads them (an upper device: the VLAN egress map,
MACsec) installs an `iface::SendInfoCtxFn` hook with
`iface::set_send_info(name, cookie, hook)`, which then receives them with
every lent frame:
`skb->priority` is `sk->sk_priority` — `tcp::core::set_priority(id, prio)`
(and `ConnectOptions::priority` for the SYN, a passive child inheriting its
listener's), `udp_sock::UdpOptions::priority`,
`ipv6_stack::Udp6TxOpts::priority`, a ping socket's
`icmp_sock::EchoSendOpts::priority` (ICMPv6 echo:
`ipv6_stack::send_icmp6_prio_in`), the packet socket's
`SO_PRIORITY` (`PacketSock::sendmsg_timed(.., priority)`); `IP_TOS` sets it
through `txq::rt_tos2priority` (`__ip_sock_set_tos`). A `SOL_SOCKET`
`SO_PRIORITY` cmsg on `sendmsg` overrides it for that send
(`__sock_cmsg_send`: exactly `CMSG_LEN(sizeof(u32))`, -EINVAL otherwise;
above 6 needs `CAP_NET_RAW` or `CAP_NET_ADMIN`, -EPERM). A forwarded packet
(`ip_forward::try_forward_from(.., rx_queue)`) carries the RX queue the
driver recorded (`skb_record_rx_queue` → `skb_tx_hash`'s
`skb_get_rx_queue`) and `rt_tos2priority(iph->tos)` (`ip_forward`).
A UDP datagram that leaves as one frame (no GSO segmentation, no
fragmentation, a resolved neighbour) is built straight into a buffer of its
queue's zero-copy pool (`NetIfaceSnapshot::tx_acquire_ipv4_proto`, the pool
of the queue the driver picks for the flow) and sent owned
(`xmit_frame_info`), as TCP segments are. So are, through
`NetIfaceSnapshot::tx_buf` (`iface::TxBuf`: a pool frame sent owned, or
memory sent lent), ARP requests and replies (`tcp_stack::arp_xmit`), ping
requests and echo replies that leave whole to a resolved neighbour,
IPv6 UDP datagrams and ICMPv6 messages that fit the MTU
(`ipv6_stack`'s `xmit_ipv6_tstamped`) and forwarded IPv4 packets that fit
(`ip_forward::send_ipv4`); anything else — fragments, frames waiting on a
neighbour, ICMP errors — is built in memory.
A zero-copy pool that runs dry is grown by `txq::TX_POOL_GROW_STEP` (8)
buffers from a `system_wq` work (`txq::tx_pool_grow`, counted in
`txq::stats::POOL_GROWN`; its free list keeps at most its cap), so a driver
may register a pool that starts small.

New TCP data is EDT-stamped from the connection's pacing rate
(`tcp::rate::pacing_rate`, `tcp_update_pacing_rate`:
`net.ipv4.tcp_pacing_ss_ratio` percent of cwnd/srtt in slow start, 200, and
`tcp_pacing_ca_ratio` after, 120, capped by `SO_MAX_PACING_RATE` through
`tcp::core::set_max_pacing_rate`) into `TxSkbInfo::edt_ns`
(`txq::edt_stamp`, `tcp_wstamp_ns`). With the `fq` qdisc grafted
(`net/src/fq.rs`, Linux `sch_fq.c`: per-flow DRR, `TC_PRIO_CONTROL`
internal FIFO, horizon drop, `qdisc_watchdog` on CLOCK_MONOTONIC) data
segments are enqueued there and held until their EDT, the TSQ charge
bounding what pacing holds; other qdiscs ignore the stamp, as in Linux.
`fq` is also a `net/core/default_qdisc` value. BBR v1
(`TCP_CONGESTION=bbr`, Linux `tcp_bbr.c` modes/gains) sets the pacing
rate from its bottleneck-bandwidth model instead of cwnd/srtt, so its
EDT stamps are spaced by `pacing_gain * bw` on this qdisc; CUBIC
remains the default and unimplemented names are refused.

A device that cuts segments gets what the connection sends in about a millisecond,
at least `net.ipv4.tcp_min_tso_segs` segments, and more on a short way: as much as it
takes for a round trip below `2 ^ tcp_tso_rtt_log` microseconds, half of that for each
time that again (`tcp::rate::piece`, `tcp_tso_autosize`). Data for which there is
little room waits for the next ACK if that comes soon (`tcp::rate::waits_for_ack`,
`tcp_tso_should_defer`, `tcp_tso_win_divisor`). The shortest round trip is that of the
last `tcp_min_rtt_wlen` seconds, 300 (`RttEstimator::update_min`).

`net.ipv4.tcp_mtu_probing` 1 looks for the largest segment that gets through once
segments do not (`tcp::mtu_probe::black_hole`), 2 from the start: the connection sends
segments of `tcp_base_mss`, tries one larger segment at a time until the bounds are
`tcp_probe_threshold` bytes apart, and begins again after `tcp_probe_interval` seconds.
The loss of such a segment is no congestion. TCPMTUPSuccess and TCPMTUPFail count them.
No segment is smaller than `tcp_min_snd_mss`, whatever the peer asks for. A connection
announces what its route takes (`tcp::dst::begin`): `RTAX_ADVMSS`, or the MTU of the way
less the headers, 256 bytes at least and 1220 over IPv6 (`tcp_dst_advmss`). A socket or
its listener with `TCP_MAXSEG` (88 to 32767, 0 for none) announces and sends no more than
that (`tcp_mss_clamp`, `tcp_parse_options`). `TCP_MAXSEG` reads as the size of the
connection's segments. Without a connection it reads as what was set, or else as the size
that the last connection had (`tcp::dst::mss_cache`), or 536.
A connection that is reset or given up leaves with its error and unread data what TCP_INFO
tells of it (`tcp::traffic::info`), until its socket is closed.

An ACK makes the congestion window larger only if the connection filled it, or half of
it in slow start (`tcp::rate::is_limited`, `tcp_is_cwnd_limited`). With
`net.ipv4.tcp_slow_start_after_idle`, which is on, a connection that sent nothing for
longer than its timeout goes on with half of the window for each timeout, and one that
does not fill its window for that time loses half of what it does not use; neither gets
less than a new connection has. This does not hold for BBR.

Traffic that is not new TCP data goes through the queue's qdisc
(`txq`, `pfifo_fast`; see `drivers/net/specification/spec.md` §3; the
`sch_fifo` kinds bypass an empty queue when their limit admits one frame,
`psched_mtu` bytes for `bfifo`, and `pfifo_head_drop` drops the head of
`sch->q`, never a requeued frame. The counters charge
`qdisc_pkt_len_segs_init`'s length and segments, so a TSO frame counts as
the packets it becomes, TCP's own offers to the driver included): with the
queue stopped it waits there and leaves at the wake, ahead of the waiting
connections. With the queue running it uses the interface's ordinary send
hook (or, for a driver with `tx_uses_picked_queue`, `try_xmit_copy` /
`try_xmit_requeue` on the picked queue). If the device refuses it there and
has not stopped its queue: a pure ACK stays owed and is retried from the
delayed-ACK timer (`__tcp_send_ack`'s fallback); an RTO retransmission is
retried after `TCP_RESOURCE_PROBE_INTERVAL` (500 ms); SYN, FIN and fast
retransmissions are covered by their retransmission timers; RST and non-TCP
frames are dropped and counted. A refusal from a driver that stopped its
queue is requeued in the qdisc (`dev_requeue_skb`). A run of the qdisc that
cannot finish — a busy refusal the driver handed back on a running queue,
a contended run, 64 frames sent (`txq::DEV_TX_WEIGHT`, `dev_tx_weight`) —
is rescheduled on the CPU's output queue (`__netif_schedule`) and finished
by `txq::net_tx_action`, a work on the CPU's high-priority workqueue pool
(`NET_TX_SOFTIRQ`).
`net.core.dev_weight`, `dev_weight_rx_bias` and `dev_weight_tx_bias` set it
(`txq::set_dev_weight`, `proc_do_dev_weight`; the RX bias is kept but NARF's
backlog polls with the NAPI budget). A queue with byte queue limits
(`TxQueue::with_bql`, `narf_net::dql`) that BQL stopped
(`__QUEUE_STATE_STACK_XOFF`) counts as stopped for every send path
(`TxQueue::xmit_stopped`), TCP's included.

### Transmit watchdog (`watchdog`, Linux `dev_watchdog` / `ndo_tx_timeout`)

A NIC with a transmit timeout implements `NetdevWatchdog`
(`tx_timed_out(now)`: a transmit waited past the timeout with carrier up and
no recovery under way; `tx_timeout()`: count it and reset) and starts
`DevWatchdog::start_for_device(weak, timeo_ns)` (or `start` for a handle that
stops it on drop). Every `watchdog_timeo` a timer-wheel timer asks
`tx_timed_out`; on a stall it queues `tx_timeout` on `system_wq` — a reset
may wait, a timer callback may not. The device is held weakly and the
watchdog stops with it. e1000, igb, ixgbe, r8169, forcedeth and igc use it.

### Network timers

Every network timer is a timer-wheel `timer_list`: one per TCP connection
(retransmit, delayed ACK, zero-window probe, keepalive, orphan FIN-WAIT-2
past a minute, transmit-wait probe, deferred accept — armed for the earliest
deadline, holding a TCB reference while pending), one per part of the table of
connections in TIME-WAIT (`tcp::tw`, armed for the first that ends), one per IPv4
fragment
queue (`ip_expire`), one per resolving neighbour (`neigh_timer_handler`:
retransmit every `RETRANS_TIME`, give up after the probe budget), and the
neighbour table's periodic GC (`neigh_periodic_work`: every 15 s once the
table holds `gc_thresh1` entries, drop FAILED entries and unused ones past
`GC_STALETIME`). No sleep pump scans connections, queues or neighbours.

`SO_KEEPALIVE` (`tcp::keepalive`) is `tcp_keepalive_timer`: it runs from the
moment a connection is open, or the option is set, in every state but
SYN-SENT, for a child from before `accept`. The peer is quiet since its last
data or acceptable ACK. With something unacknowledged or unsent there are no
probes, and the timer starts over. `TCP_USER_TIMEOUT`, if set, decides in
place of `TCP_KEEPCNT`, after one unanswered probe at least. Giving up sends
a reset.

### TCP retransmission timeout (`tcp::retransmit`, `tcp::recovery`)

The estimator is `tcp_rtt_estimator`: `RTO = SRTT + rttvar`, where `rttvar`
follows four mean deviations up at once, comes down a quarter of the way per
round trip and never goes under `tcp_rto_min_us` (200 ms). So the timeout is
at least 200 ms above the round-trip time. Back-off doubles it up to
`tcp_rto_max_ms` (120 s) and lasts until a usable RTT measurement arrives.

`tcp_retransmit_timer` / `tcp_write_timeout` decide when to give up. The
limits are times, not counts: a connection ends when its first unanswered
retransmission is as old as `tcp_retries2` (15) retransmissions would take
starting from 200 ms, 924.6 s; an orphan gets `tcp_orphan_retries` (0 stands
for 8, 102.2 s); `TCP_USER_TIMEOUT` replaces the time, and the timer is
brought forward to it. After `tcp_retries1` (3) the route is looked up again
and, with `tcp_mtu_probing`, the segment size lowered (`tcp::mtu_probe`). A connection keeps
its way (device, next hop, metrics) until the routes change (`tcp::way`, `__sk_dst_check`):
each namespace counts, for IPv4 and for IPv6, the changes of its routes and rules, of the state,
the MTU and the hardware address of its devices, of its IPv4 addresses, and of what redirects
say (`route::changes_in`, `ipv6::route::changes_in`; `rt_genid`, `fn_sernum`). The next segment
after a change looks the way up again, and the segment size follows its MTU
(`tcp_current_mss`). While there is no way, nothing is sent and each segment looks for one
again; it counts in `OutNoRoutes`, and over IPv6 leaves the soft error `ENETUNREACH`
(`__ip_queue_xmit`, `inet6_csk_xmit`). What an ICMP error said of the MTU of a way goes with
the route to it (`ip_pmtu::forget`, `ipv6_stack::path_mtus_forget`; `rt6_flush_exceptions`) and
follows the MTU of its device (`ip_pmtu::device_mtu_changed`, `fnhe_update_pmtu`). An ACK that advances `SND.UNA` renews the budget. An active open gets
`tcp_syn_linear_timeouts` (4) timeouts of 1 s and then `tcp_syn_retries` (6)
that back off, and no more time than the latter take from the first SYN on; a
SYN-ACK gets `tcp_synack_retries` (5). After the handshake `ssthresh` is not set
and the window is 10 segments, or one (`tcp_init_transfer`) if more than one SYN
or SYN-ACK was resent, at least one of them by the timer, and the peer's echoed
timestamp does not show that the first one arrived. A handshake without a round
trip, since the SYN was resent or a SYN cookie kept no record of it, takes it
from the timestamp the peer echoes, and without that its first timeout is 3 s.

A connection has one transmit timer (`icsk_pending`, `recovery::XmitTimer`):
the timeout, the tail loss probe and the RACK reordering window replace each
other. The first segment in flight starts the timeout, later ones leave it.
With SACK and `tcp_early_retrans` 3 or 4, and outside recovery, the probe
replaces it (`tcp_schedule_loss_probe`): `2 * SRTT + 2 ms`, or
`+ tcp_rto_min_us` for a lone segment, at most the time the timeout has left.
`tcp_send_loss_probe` sends the next segment of new data if the peer's window
takes it, whatever the congestion window and Nagle say, else the last segment
sent, and never bytes that were not sent before. One probe is outstanding at
a time; an ACK past the probed data without a D-SACK for it shows that the
probe repaired a loss, and reduces the window (`tcp_process_tlp_ack`).

The end of the data that fills no segment waits while a segment below the MSS
is in flight, so that more may join it, but never with a FIN or urgent data
(`tcp_nagle_test`, `rate::nagle_holds`). With `TCP_CORK`, and for a write with
`MSG_MORE`, it waits with nothing in flight too, until the timer that asks for a
window sends it, after a timeout and 200 ms at least (`tcp_check_probe_timer`).
`setsockopt_int` sends nothing: `push_pending` after it does, for TCP_NODELAY and the
end of TCP_CORK (`__tcp_sock_set_nodelay`, `__tcp_sock_set_cork`). TCP_NODELAY sends what
is queued by then even with TCP_CORK on, up to the end of the last buffer that Linux would
have for it, with what still goes into that buffer (`TCP_NAGLE_PUSH`, `rate::queued`,
`tcp_xmit_size_goal`). The congestion window, `ssthresh` and what is in flight count
segments: each takes one unit, however short it is, and a retransmission too
(`LossState::packets_out`). One piece takes half of the window at most, and there is always
room for a segment with nothing in flight (`tcp_cwnd_test`). A segment has at most half of the largest window that the peer has
offered (`tcp_bound_to_half_wnd`). One that does not fit the peer's window, with the FIN
that goes with it, waits as a whole (`tcp_snd_wnd_test`); a larger piece, which the device
cuts, goes up to the end of the window (`tcp_mss_split_point`, `rate::fitting`). The timer
that asks for a window, with nothing in flight, sends one segment, cut to what fits
(`tcp_write_wakeup`).

Congestion states are Linux's (`recovery::CaState`, reported as
`tcpi_ca_state`: Open, Disorder, CWR, Recovery, Loss) and
`tcp_fastretrans_alert` moves between them. The sender remembers every range
the peer SACKed, at most 128, until SND.UNA passes it. The window comes down
over a round trip (`tcp_cwnd_reduction`), to 717/1024 with CUBIC and to a half
with NewReno. In slow start an ACK opens it by the segments that it acknowledges
(`tcp_slow_start`), and past the threshold NewReno by one in each window of them
(`tcp_cong_avoid_ai`). CUBIC (`net/src/tcp/cubic.rs`) follows its curve there, by at most
half of what is acknowledged (`bictcp_update`), and ends slow start when the ACKs of a round
come in over half of the shortest round trip or their round trip grows (`hystart_update`;
`TcpExtTCPHystart*` count that).

Every outstanding segment carries Linux's marks (`retransmit::OutSeg`: SACKed,
lost, resent, ever resent). `recovery::in_flight` is `tcp_packets_in_flight`:
what is sent, less what is SACKed or lost, and what was resent. Losses are
found in three ways, and `tcp_xmit_retransmit_queue` then resends what is
lost, oldest first, as far as the congestion window allows, ahead of new data.
`SND.NXT` never goes back.

Past 256 records, segments sent within an eighth of a round trip share one, up
to 64 KiB, as they share an skb in Linux; past 1024 records all do. Such a
record gives no RTT sample. RACK counts its age from the newest segment and the
round trip of a delivered part from the oldest, so it never finds a loss early.

- With SACK, RACK (`tcp_rack_detect_loss`): a segment is lost when one sent
  after it arrived and it has been out for the round trip of the last
  delivered segment and a reordering window. Each segment is judged by its own
  age, resent ones too. The window is a quarter of the least round trip, one
  step more after a D-SACK, and nothing in recovery or with `tcp_reordering`
  (3) segments SACKed unless the connection has seen reordering. The timer runs
  until the last segment that is only late is overdue. `tcp_recovery` bit 2
  keeps the window fixed, bit 4 leaves the SACK count out.
- Without SACK, as many duplicate ACKs as `tcp_reordering`, and then every ACK
  that does not end the recovery, condemn the oldest segment
  (`tcp_newreno_mark_lost`). Each duplicate ACK takes one segment out of
  flight.
- A timeout condemns everything not SACKed, except what RACK would call recent
  (`tcp_timeout_mark_lost`). If the oldest segment was SACKed the receiver has
  dropped what it held, and all of it counts as lost.

A segment that is still in the transmit queue of its device is not resent
(`skb_still_in_host_queue`); the connection goes on when the device has sent
some of what it holds. A device without `TxBackpressure` does not tell. The
bytes are counted for the connection, not for each segment, so a second after a
segment was given to the device it counts as sent.

A segment the local queue or device drops puts the connection in CWR
(`tcp_enter_cwr`), with one reduction until data sent later is acknowledged.
It was not sent: new data stays unsent and a retransmission stays to be
resent, until the next ACK, or with nothing in flight the probe timer. A device
that is down or has no carrier is no such case (`noop_qdisc`, `NET_XMIT_CN`):
the segment counts as sent and is repaired with back-off.

With `tcp_frto` the sender first tests after a timeout whether it was
spurious (`tcp_process_loss`): the first ACK that advances is answered with
new data, and an ACK of data that was never resent ends the recovery. That,
an echoed timestamp from before the retransmission, or a D-SACK for every
retransmission restores the window and `ssthresh` (`tcp_try_undo_*`).

What arrived is acknowledged as in Linux (`tcp::delack`). The ACK goes out at
once for the first 16 segments of a connection and for as many after data that
came again or past the window (`tcp_enter_quickack_mode`), for the first three
segments past a gap, and for more than one full segment if the window can move on with it
(`__tcp_ack_snd_check`). Else data of ours takes it along, or the read that
makes room or empties the buffer sends it (`__tcp_cleanup_rbuf`), or a timer
does after 40 ms at first and at most `TCP_DELACK_MAX`
(`tcp_send_delayed_ack`, counted under `DelayedACKs`). A connection whose
application answers what it reads is in ping-pong mode, after
`net.ipv4.tcp_pingpong_thresh` answers in a row, and has no quick mode; the
peer's FIN brings that too, so that ours takes its ACK along. `TCP_QUICKACK`
reads and sets that mode. In FIN-WAIT a FIN is acknowledged at once.
After those three, one ACK stands for up to `net.ipv4.tcp_comp_sack_nr`
segments past the gap (`tcp::comp_sack`, counted under `TCPAckCompressed`). A
high-resolution timer sends it after `tcp_comp_sack_rtt_percent` of the round trip (33) and at most
`tcp_comp_sack_delay_ns`, give or take `tcp_comp_sack_slack_ns`; a segment of
ours takes it along; and it goes out before a range that no ACK has named among
the first two blocks would move further back. A peer without SACK gets an ACK
for each segment.
The receiver reports what arrived twice in a D-SACK (`tcp_dsack_set`), unless
`tcp_dsack` is 0: what of a segment lies below `RCV.NXT` or is held out of order
already, as far as that is one range (`tcp_dsack_extend`). It is the first SACK
block of the next segment sent, and of no other. The blocks after it are ranges
the receive buffer holds; data dropped for want of a window is not SACKed. The
ACK for data that fills a gap, or part of one, is not delayed.

`tcp::mib` counts these events per network namespace under Linux's names;
`/proc/net/netstat` shows all of Linux's `TcpExt` columns, 0 where NARF
counts nothing.

`tcp::snmp` counts for the `Tcp` line of `/proc/net/snmp`, in `Tunables::mib` of the
connection's namespace (`narf_lib::sysctl::tcp_mib`), so that a segment takes no lock
for it. `AttemptFails` has opens that a reset, an error or a timeout ended
(`tcp_done`) and requests of a listener that a reset or a new SYN did
(`tcp_check_req`), not those whose SYN-ACK nobody answered nor sockets closed
before their SYN was answered. `EstabResets` has connections that left ESTABLISHED or
CLOSE-WAIT for CLOSED (`tcp_set_state`). `InSegs` has every segment, bad ones too,
`InErrs` those with a wrong checksum or data offset and a SYN in ESTABLISHED,
`OutSegs` every segment but repeated data and SYNs, a frame that a device cuts as
the segments it makes, and `RetransSegs` the repeated ones, among them SYN-ACKs, which
are in both. `CurrEstab` is counted when it is read. What `tcp::tw` sends counts as the
ACK or reset that it is (`tcp_v4_send_ack`).

A connection between two sockets of the host counts the segments that it takes on `lo`
(`tcp::within_host`), each as sent and as received: a SYN, a SYN-ACK and an ACK, or the
reset that refuses it, and the SYNs that a listener without room drops; data in segments
of the MSS that the MTU of `lo`, `TCP_MAXSEG` of both ends, the extension headers of the
sender and half of the window (`tcp_bound_to_half_wnd`) leave; a FIN and its ACK where an end shuts down or closes. The
first segments that a side gets are acknowledged at once (`tcp_in_quickack_mode`). After
those, and at a side that answers, the ACK goes with its data, once the reader has taken
all, or more than one segment, when half a window waits for it, or after 40 ms. The end of
a write that fills no segment waits for the ACK of the one before (`tcp_nagle_check`), or up
to 200 ms with TCP_CORK or MSG_MORE, and is one segment with what is written until then or
the FIN; the reader has it at once. A reset, with `OutRsts` and `EstabResets`, is what a
close with unread data, one with SO_LINGER and no time, one with a TCP_LINGER2 below 0
before the other end's FIN, `connect(AF_UNSPEC)`, a listener that stops before it accepted,
and data for a closed socket bring. One that TCP_DEFER_ACCEPT holds back counts in
`PassiveOpens` once it is established, and a reset before that in `AttemptFails`. The
probes of an idle connection
with SO_KEEPALIVE, and of one whose reader leaves no room, are counted with their answers
when it is used again, ends or the file is read. The connection holds its counters
and its MSS, and looks at the MTU again only after some MTU has changed, so that data
takes no lock for this.

When the peer closes its window over data in flight, the retransmissions are
its window probes: they back off, count as no timeout, and end the connection
only after `2 * tcp_rto_max_ms` without any ACK. With nothing in flight the
probe timer asks for the window (`tcp_probe_timer`): after one timeout, at
least 200 ms, then after twice that and so on up to `tcp_rto_max_ms`. Any ACK
starts the count again; `tcp_retries2` probes without one, the orphan's limit,
or `TCP_USER_TIMEOUT` since the first probe end the connection. If data fits
the window when the timer fires, the data is the probe (`tcp_write_wakeup`).

### Receive batches

`iface::rx_batch(name)` resolves the ingress device once per receive poll and
returns an `RxBatch`; `RxBatch::receive(frame, timestamp)` delivers a frame
whose native XDP action was PASS without touching the interface registry,
and the batch's packet, byte and multicast counts are added to the
interface's per-CPU receive counters (Linux `dev->tstats`) when it is
dropped; every counter reader folds them into the interface totals. A
receive path that keeps an `iface::RxHandle` (as a driver holds its
`net_device`) gets its batches from `RxHandle::batch()`, which reads the
registry only after a writer changed it (the registry's generation, bumped
by every mutable borrow): a steady-state poll takes no global lock.
`RxHandle::name()` is the name the handle resolves; a driver whose pumps
start before probe publishes its netdev rebuilds the handle when its own
name changes. A batch whose device has the empty (unpublished) name
delivers nothing, as `publish::deliver_rx` does: no frame reaches the stack
without its device. `iface::on_native_rx_timestamped` remains for callers
that deliver single frames by name.

IPv4 and IPv6 share one TCB state machine, congestion/retransmit machinery,
socket buffers, and errno path. Family-specific connected and listener
indexes retain full-width addresses and include the network-namespace ID.
The lookup/index locks are never held while taking a TCB lock; this mirrors
the lock separation in `tcp_v4_rcv`/`tcp_v6_rcv` and
`inet_csk_get_port`, where hash-bucket locking protects membership and the
socket lock protects protocol state.

| Condition | Result | Linux source |
| --- | --- | --- |
| `connect`: no interface | `ENETUNREACH` | `fib_lookup` (include/net/ip_fib.h) |
| `connect`: next hop unresolvable | `EHOSTUNREACH` | `ipv4_link_failure` → `tcp_v4_err` |
| `connect`: RST to the SYN | `ECONNREFUSED` | `tcp_reset` |
| `connect`: ICMP error in SYN-SENT | `icmp_err_convert[code]`; TIME_EXCEEDED `EHOSTUNREACH`; PARAMETERPROB `EPROTO` | `tcp_v4_err`, net/ipv4/icmp.c |
| `connect`: no answer | `ETIMEDOUT` (or the soft ICMP error) | `tcp_write_err` |
| RST in ESTABLISHED / FIN-WAIT / CLOSING / LAST-ACK | `ECONNRESET` | `tcp_reset` |
| RST in CLOSE-WAIT | `EPIPE` | `tcp_reset` |
| RST in TIME-WAIT | ends TIME-WAIT unless `tcp_rfc1337` is set; no error (unread bytes, then `0`) | `tcp_timewait_state_process` |
| retransmit or keepalive give-up | `sk_err_soft` if set, else `ETIMEDOUT` | `tcp_write_err` |
| ICMP error once established | soft only: `SO_ERROR`, or the errno of a later timeout; never aborts | `tcp_v4_err` (RFC 1122 §4.2.3.9) |
| ICMP FRAG_NEEDED / REDIRECT / SOURCE_QUENCH; quoted seq outside `[snd_una, snd_nxt]` | ignored | `tcp_v4_err` |
| `recv`: data queued | the data, whatever the state — also after a reset | `tcp_recvmsg_locked`, `tcp_done` |
| `recv`: peer FIN received (`SOCK_DONE`) | `0` | `tcp_recvmsg_locked` |
| `recv`: pending error | that errno, once; then `0` | `sock_error`, `tcp_done` |
| `recv`: after `SHUT_RD` / connection closed | `0` | `RCV_SHUTDOWN` |
| `recv`: live, nothing queued | `EAGAIN` | `tcp_recvmsg_locked` |
| `send`: pending error | that errno, once; then `EPIPE` | `sk_stream_error` |
| `send`: after `SHUT_WR` / connection closed | `EPIPE` (caller raises `SIGPIPE` unless `MSG_NOSIGNAL`) | `tcp_sendmsg_locked` |
| `send`: send buffer full | `EAGAIN` | `sk_stream_wait_memory` |
| `shutdown`: connection closed (incl. TIME-WAIT) | `ENOTCONN` | `inet_shutdown` |
| `shutdown`: `how > SHUT_RDWR` | `EINVAL` | `inet_shutdown` |
| `SO_ERROR` | pending error, else the soft error; each cleared by the read | `sk_getsockopt` |
| `setsockopt` SO_TYPE / SO_PROTOCOL / SO_DOMAIN / SO_ERROR | `ENOPROTOOPT` | `sk_setsockopt` |

A connection's TCB is freed when it ends, while Linux keeps `struct sock`
until the fd closes. So the pending error, `SOCK_DONE` and the unread
received bytes (`sk_receive_queue`, which `tcp_done` leaves alone) of a
connection that was aborted are kept by TCB id until `close` / `release`
(bounded: the oldest entry is evicted past 4096). `recv` and `SIOCINQ` drain
those bytes before the error or EOF.

Deviation: `iface::for_dst` falls back to the primary interface when no
route matches, so `ENETUNREACH` is reported only when no interface exists,
not for every destination without a route.

`NetIfaceEntry::ownership_epoch` and the corresponding snapshot field are
an additive nonzero identity fence for retained interface controls. A fresh net
device registration, namespace transfer, actual administrative DOWN or changed
MAC receives a fresh epoch under the interface lock. No-change operations retain
it. Zero marks counter exhaustion and consumers must refuse it; epochs never
wrap or revive an earlier identity. Observing an epoch grants no capability or
frame admission. Ordinary Ethernet link, carrier, routing and send behavior is
unchanged. Native asynchronous wireless controls use this fence so a namespace
away/back or DOWN/UP cycle cannot revive a prior socket/mode operation.

### Receive core (`rx_core`, Linux `__netif_receive_skb_core`)

Every frame whose XDP verdict was PASS, from the bytes-only and the
metadata entries alike, goes through software GRO
(`gro::napi_gro_receive`) and then, merged or not,
`rx_core::netif_receive_skb(dev, name, net_ns_id, frame, meta, queue)`;
`raw_sock::netif_receive*` run the same core without the stack's protocol
handlers (`rx_core::netif_receive_hooks`). `rx_core::RxSkb` is the skb it
passes on: the frame from the MAC header, `net_off`, `protocol`,
`pkt_type`, the present tag `vlan` (`(tci, tpid)`), the driver's `RxMeta`
and the recorded queue. In Linux's order:

- `eth_type_trans` (`rx_core::eth_proto`, `raw_sock::eth_skb_pkt_type`);
  a hardware-stripped tag is `skb->vlan_all` with `ETH_P_8021Q`.
- `skb_vlan_untag` (`rx_core::skb_vlan_untag`) for an `ETH_P_8021Q` /
  `ETH_P_8021AD` protocol and no tag present: the tag moves out of the bytes
  (the MAC addresses move up), the protocol is the encapsulated one
  (`vlan_set_encap_proto`: below `ETH_P_802_3_MIN` it is `ETH_P_802_2`;
  Linux 7.4 has no raw-IPX case here or in `eth_type_trans`). A frame
  shorter than `net_off + VLAN_HLEN` (`pskb_may_pull(skb, VLAN_HLEN)`) is
  freed before any hook sees it.
- The `ptype_all` taps (`raw_sock::deliver_ptype_all`).
- `check_vlan_id` for a tag nothing claimed: a non-zero VID is
  `PACKET_OTHERHOST` (`RxSkb::vlan_otherhost`); VID 0 over another tag
  strips the priority tag and examines the inner one, at most
  `VLAN_MAX_DEPTH` (8) deep (deeper is dropped); the tag is then cleared.
- `skb->dev->rx_handler` (`iface::run_rx_handler`, MACsec) after
  `vlan_do_receive` found no VLAN device and before `check_vlan_id` (Linux's
  order): consumed stops, a window passed on
  becomes the frame, and after `RxHandlerResult::Exact` the frame goes
  through `check_vlan_id` like any other and then only to hooks bound to a
  device (`deliver_exact`).
- The protocol-specific hooks (`raw_sock::deliver_ptype_base(dev, orig,
  skb)`: unbound hooks, hooks bound to `orig_dev` and to `skb->dev`;
  `PACKET_ORIGDEV` reports `orig_dev` as `sll_ifindex`).
- `tcp_stack::l3_receive`: a `PACKET_OTHERHOST` frame — from
  `check_vlan_id`, or from `eth_type_trans` (a unicast destination other
  than the address of the device it is delivered on; a legacy unnamed
  ingress and `lo` are not checked) — is dropped by ARP, IPv4 and IPv6,
  the latter two counting `rx_otherhost_dropped`
  (`iface::note_rx_otherhost_dropped`), after the taps saw it. Then the
  protocol handler for `protocol` over `frame[net_off..]`.

### Receive packet / flow steering (`rps`)

`rx_core::netif_receive_skb` is `netif_receive_skb_internal`: while
`rps::rps_needed()` (an `rps_map` or the socket flow table exists),
`rps::steer` runs `get_rps_cpu` and, when it picks a CPU, the frame goes to
that CPU's backlog (`enqueue_to_backlog`: dropped with the device's
`rx_dropped` when the device is not running or the queue is past
`NETDEV_MAX_BACKLOG`). Each CPU's backlog is drained by a task pinned to
it with the receive-pump spec (`napi::rx_pump_spec`), spawned on first use
and woken when its queue turns non-empty (`napi_schedule_rps`);
`process_backlog` runs `rx_core::netif_receive_skb_core` (the core
without RPS) in `DEFAULT_BUDGET` polls. GRO ran before steering, on the
receiving CPU, so a backlog carries merged frames.

- `get_rps_cpu`: the recorded RX queue (none: queue 0); no map and no flow
  table for it → no steering; `rps::skb_get_hash` (a driver L4 hash as
  given, anything else recomputed: `__skb_get_hash` over the flow keys,
  siphash with a boot key, both directions alike, 0 → 1), stored on the
  skb (`__skb_set_sw_hash`); RFS when both tables exist (the socket table
  entry for the hash, the queue's `rps_dev_flow` at `hash_32(hash, log)`,
  switching CPU only once the old CPU's `input_queue_head` passed the
  flow's `last_qtail`); else `map[reciprocal_scale(hash, len)]`; an offline
  CPU → no steering.
- `rps::store_rps_map(uid, queue, text)` / `show_rps_map`:
  `bitmap_parse` over `nr_cpu_ids` bits (`EINVAL` bad characters,
  `EOVERFLOW` a chunk over 32 bits or bits past `nr_cpu_ids`), the online
  CPUs of the mask, an empty mask removes the map; read as `%*pb`.
- `rps::store_rps_flow_cnt` / `show_rps_flow_cnt`: `kstrtoul(.., 0)`,
  rounded up to a power of two, at least 2 (`EINVAL` for 1), 0 removes.
- `rps::set_sock_flow_entries(n)` / `sock_flow_entries()`
  (`rps_sock_flow_sysctl`): rounded up to a power of two, above `1 << 29`
  (or negative) `EINVAL`, every entry reset, 0 removes; also `rfs_needed`.
- Sockets: `rps::sock_rps_record_flow_hash(hash)` (`rps_record_sock_flow`),
  `sock_rps_delete_flow`; TCP records the frame hash of each segment of a
  connected TCB (`sock_rps_save_rxhash`, from the receive core's per-CPU
  current hash) and `recv` on an ESTABLISHED connection records the flow
  for the calling CPU (`inet_recvmsg` → `sock_rps_record_flow`).
- `rps::softnet_stat(cpu)`: processed, dropped, received_rps;
  `rps::render_softnet_stat()` is `softnet_seq_show` (a line per online
  CPU, fifteen `%08x` columns: processed — every `__netif_receive_skb_core`
  round on the CPU, `rps::note_processed` —, dropped, `time_squeeze` (0),
  four retired fastroute counters and `cpu_collision` (0), received_rps —
  the IPIs `napi_schedule_rps` sends to another CPU's empty backlog —,
  the flow-limit count, the backlog length, the CPU, the input and process
  queue lengths; NARF has no separate process queue, so that one is 0).
- `skb_flow_limit` in `enqueue_to_backlog`: with a table for the
  enqueueing CPU (`rps::store_flow_limit_cpu_bitmap` /
  `show_flow_limit_cpu_bitmap`, `flow_limit_cpu_sysctl`;
  `rps::set_flow_limit_table_len` / `flow_limit_table_len`,
  `flow_limit_table_len_sysctl`, a power of two or `EINVAL`, default 4096,
  read when a table is allocated) and the target backlog at least half
  full, a flow holding more than 64 of the last 128 `FLOW_LIMIT_HISTORY`
  slots is dropped (`cpu_backlog_drop`). A frame for a device that is not
  running drops without counting on the CPU (`bad_dev`).
- `rps_default_mask` per namespace (`rps::show_rps_default_mask(ns)` /
  `store_rps_default_mask(ns, text)`, `rps_default_mask_sysctl`; no
  isolated CPUs, so `rps_cpumask_housekeeping` keeps the mask):
  `rps::rx_queue_default_mask(ns, uid, queue)` gives a queue created
  afterwards the mask as its map when it is not empty
  (`rx_queue_add_kobject` → `rx_queue_default_mask`; sysfs calls it for
  every `queues/rx-<n>` it creates).
- `rps::netif_set_real_num_rx_queues(name, old, new)`: the queues past
  `new` lose their map and flow table (`rx_queue_release`) and sysfs
  re-publishes the device (`NetSysfsEvent::Updated`), adding or removing
  `queues/rx-<n>`; `ETHTOOL_SCHANNELS` (ioctl and netlink) calls it after
  a successful `set_channels`, and a driver that changes its RX queue count
  otherwise calls it where Linux calls `netif_set_real_num_rx_queues`.

Files (installed by `narf-userspace` at `init_per_task_state` over
`narf_filesystem::sysfs::install_net_rx_queue_hooks` and `register_sysctl`):
`/sys/class/net/<dev>/queues/rx-<n>/rps_cpus` and `rps_flow_cnt` for
`n < real_num_rx_queues` (`rps::real_num_rx_queues`: the driver's channel
count, else 1; stores need CAP_NET_ADMIN, `EPERM`; `EOVERFLOW` and `ERANGE`
reach `write(2)` unchanged), `/proc/sys/net/core/rps_sock_flow_entries`,
`rps_default_mask` (the caller's namespace), `flow_limit_cpu_bitmap`,
`flow_limit_table_len`, and `/proc/net/softnet_stat`.

- Accelerated RFS (`CONFIG_RFS_ACCEL`): a driver registers
  `rps::RxFlowSteer` (`rx_cpu_rmap_lookup` = `cpu_rmap_lookup_index`,
  `ndo_rx_flow_steer`) with `rps::netif_set_rx_flow_steer(uid, ..)`.
  When RFS switches a flow to a CPU (`set_rps_cpu`) for a frame with a
  recorded queue on a device with `NETIF_F_NTUPLE` active, and the CPU's
  queue differs and has a flow table whose entry for the hash holds no
  active filter of another flow (`rps_flow_is_active`: fewer than `10 <<
  log` packets processed since), the driver is asked to steer the flow
  there; on success the entry of that queue's table takes the filter id
  and hash and becomes the flow's entry. `rps::rps_may_expire_flow(uid,
  rxq, flow_id, filter_id)` tells a driver whether a filter may go.

- UDP: `__udp_queue_rcv_skb` / `__udpv6_queue_rcv_skb` save the frame's
  hash in a connected socket's `sk_rxhash` (`udp_sock::sock_rps_save_rxhash`
  with `rps::current_rx_hash()`; in-kernel `UdpSocket::sk_rxhash` and the
  userspace datagram sockets), and `recvmsg` on a connected socket records
  it for the calling CPU (`inet_recvmsg` / `inet6_recvmsg` →
  `sock_rps_record_flow`; not for `MSG_ERRQUEUE`).

LINUX-GAP: `net.core.netdev_max_backlog` is not wired to
`NETDEV_MAX_BACKLOG`.

### VLAN devices (`vlan`, Linux `net/8021q`)

`ip link add link <dev> name <name> type vlan id <vid> [protocol 802.1ad]
[reorder_hdr on|off] [loose_binding on|off] [ingress-qos-map ...]
[egress-qos-map ...]` creates an interface through the `vlan` link kind
(`vlan::VLAN_LINK_OPS`). `IFLA_INFO_DATA` (`vlan::parse_data`,
`vlan_policy`) holds `IFLA_VLAN_ID` (u16), `IFLA_VLAN_PROTOCOL` (be16,
default `ETH_P_8021Q`), `IFLA_VLAN_FLAGS` (`{flags, mask}`) and the
`IFLA_VLAN_{INGRESS,EGRESS}_QOS` nests of `IFLA_VLAN_QOS_MAPPING`.

- `vlan_validate`: `IFLA_ADDRESS` of another length `EINVAL`, invalid
  `EADDRNOTAVAIL` ("8021q: Invalid link address"); no data `EINVAL`
  ("8021q: VLAN properties not specified"); a protocol other than 802.1Q /
  802.1ad `EPROTONOSUPPORT`; VID ≥ 4095 `ERANGE`; unknown flags in
  `flags & mask` `EINVAL`.
- `vlan_newlink`: no VID or no `IFLA_LINK` `EINVAL`, unknown link
  `ENODEV`, a non-Ethernet link `EOPNOTSUPP`, an existing device for the
  same `(link, protocol, VID)` `EEXIST`, `IFLA_MTU` above the link's MTU
  `EINVAL`. The device starts down with `REORDER_HDR`, the link's MTU and
  (without `IFLA_ADDRESS`) its address (`NET_ADDR_STOLEN`), the default
  name `vlan%d`, driver info "802.1Q VLAN Support" 1.8 (firmware "N/A"),
  and the link's carrier / dormant / testing state; `iface::vlan_vid_add` registers its VID
  on the link first. Its frame-ring offloads (`vlan_dev_fix_features`) are
  the link's checksum / TSO offloads for tagged frames: those its
  `dev->vlan_features` allow, which a driver publishes with
  `vlan::set_vlan_features(name, NETIF_F_* bits)` when its transmit path
  finds the network header past an in-frame tag; without that, the link's
  own offloads when it inserts 802.1Q tags in hardware, else none. Never
  `NETIF_F_RXCSUM` or tag insertion; TSO only with checksum and with the
  link's `max_tso_bytes` (`netif_inherit_tso_max`; LINUX-GAP: no
  `NETIF_F_GSO_SOFTWARE` on the VLAN device, the stack segments instead).
- Receive (`vlan::vlan_do_receive`, called by the receive core for a
  present tag and again after a stripped priority tag): the device for
  `(skb->dev, proto, VID)` takes the frame (`another_round`: generic XDP and
  bypass claims of that device, its taps, then its stack); a device that is
  down frees the frame; `PACKET_OTHERHOST` becomes `PACKET_HOST` for the
  device's own address; without `REORDER_HDR` the tag is put back into the
  frame and the network header moves to 18 (`vlan_insert_inner_tag`);
  `RxSkb::priority` from the ingress map; the device counts rx packets,
  multicast and the bytes past the MAC header. Protocol-specific packet
  hooks bound to the link still see the frame (`orig_dev`).
- Transmit (the device's send hook, `vlan_dev_hard_start_xmit` +
  `validate_xmit_vlan`, installed with `iface::set_send_info`): TCI = VID |
  the egress map's PCP for `skb->priority` (`TxSkbInfo::priority`), which
  goes on to the link with the recorded queue; 802.1Q on a link
  with `OffloadCapabilities::vlan_insert` passes it in `TxMeta::vlan_tag`,
  otherwise the tag is pushed into the frame with the device's protocol. A
  frame already carrying the device's tag in-band (no `REORDER_HDR`) has it
  popped into `TxMeta::vlan_tag` when the link inserts tags. An offload the
  link cannot do on the tagged frame is done in software first
  (`validate_xmit_skb`: TSO segmented, the L4 checksum completed).
- Open / stop: opening needs the link up unless `LOOSE_BINDING`
  (the device's `ndo_open` → `vlan::vlan_dev_open_check`, `ENETDOWN`);
  an address other than the link's joins its unicast list while up; address
  lists follow to the link while up (`vlan_dev_set_rx_mode`), promiscuity and
  allmulti also while down (`vlan_dev_change_rx_flags`); stop takes the lists
  off and carrier down (not with `BRIDGE_BINDING`). A device that goes gives
  its promiscuity and allmulti references back (`vlan_dev_uninit`). A link that
  is in the middle of another change is told later (`rx_mode::defer_busy`).
- MTU above the link's: `ERANGE` (`vlan_dev_change_mtu`). An invalid new
  address: `EADDRNOTAVAIL`.
- The link's events (`vlan_device_event` on the netdev notifier chain,
  registered with the first VLAN device): up / down
  brings non-loose VLAN devices up / down (`vlan_dev_work`); a carrier
  change transfers to every VLAN device (`netif_stacked_transfer_operstate`,
  not with `BRIDGE_BINDING`); a smaller MTU shrinks larger VLAN devices; an
  address change runs `vlan_sync_address`; unregistering the link
  unregisters its VLAN devices. `RTM_DELLINK` of a VLAN device closes it,
  unregisters it and deletes its VID from the link.
- The device is an upper device of the link (`netdev_adj`).
- ethtool (`vlan_ethtool_ops`) and timestamping: the device's `NicControl`
  answers `link_ksettings`, `timestamp_info` / `clock_index`,
  `hwtstamp_get` / `hwtstamp_set` (-EOPNOTSUPP across namespaces) with the
  link's driver; every other op -EOPNOTSUPP.
- GVRP / MVRP (`vlan::garp`, `vlan::mrp`: `net/802/garp.c`,
  `net/802/mrp.c`): the first VLAN device on a link starts its GARP and MRP
  applicants (group `01:80:c2:00:00:21` joined, join timer below 200 ms,
  MRP periodic timer 1 s), the last one stops them after a final transmit
  opportunity. A device with `GVRP` / `MVRP` declares its VID on open and
  when the flag is set while it runs, and withdraws it when the flag is
  cleared or the device is deleted (802.1Q only). PDUs are Linux's (GARP in
  LLC UI frames, MRP `ETH_P_MVRP` VectorAttributes); received ones
  (`vlan::ptype_base_rcv`, after the packet sockets) drive the applicant.
- vconfig (`vlan::vlan_ioctl_handler(net_ns_id, &mut [u8;
  VLAN_IOCTL_ARGS_LEN], net_admin) -> Result<copy_back, errno>`, from
  `SIOCGIFVLAN` / `SIOCSIFVLAN` on any socket): `ADD_VLAN_CMD` names the
  device by the namespace's name type (default `<dev>.<vid>`), `DEL`,
  `SET_VLAN_{INGRESS,EGRESS}_PRIORITY`, `SET_VLAN_FLAG`,
  `SET_VLAN_NAME_TYPE`, `GET_VLAN_REALDEV_NAME`, `GET_VLAN_VID`; ENODEV
  before EPERM, -EOPNOTSUPP otherwise.
- `/proc/net/vlan/config` (`vlan::proc_config_show(net_ns_id)`) and
  `/proc/net/vlan/<dev>` (`vlan::proc_dev_show(name)`), mode 0600; the
  procfs owner installs the per-device hooks with
  `vlan::install_proc_hooks(add, remove)`.
- `ip -d link show`: `vlan_fill_info` (`IFLA_VLAN_PROTOCOL`, `IFLA_VLAN_ID`,
  `IFLA_VLAN_FLAGS {flags, ~0}` when non-zero, the QoS nests) and
  `IFLA_LINK`.

Without `REORDER_HDR` the tag is part of the link header the stack (and a
`SOCK_DGRAM` packet socket) builds on the device (`vlan_dev_hard_header`,
`vlan::dev_hard_header`, run from `NetIfaceSnapshot::xmit_*` for a frame of
no packet socket): the device's own taps and qdisc see it tagged, with the
egress map's PCP for `skb->priority`.

### Bonding devices (`bonding`, Linux `drivers/net/bonding`)

`ip link add <name> type bond [options]` (`bonding::BOND_LINK_OPS`, default
name `bond%d`) or `+<name>` written to `/sys/class/net/bonding_masters`
creates a bond in the network namespace of the caller, or in the one that the link
request names, or in that of the sysfs which the file is in: carrier off, a random
locally administered address (`NET_ADDR_RANDOM`), mode balance-rr, driver
info "bonding" with firmware version 2. A bond never changes its namespace
(-EINVAL) and goes with it. `RTM_DELLINK` and `-<name>` close it, release
its slaves and unregister it.

Files: `main` (enslave, release, active slave, carrier), `xmit`, `hash`,
`monitor`, `options`, `netlink`, `sysfs`, `proc`, `ad`, `arp`, `alb`.

- Locks: `rtnl_lock` serializes every change. `BondDev::state` is a short
  spinlock over the parameters and slaves, never held over a transmit, an
  interface setter, a notifier or the proc and sysfs hooks. Works
  (`mii_work`, `arp_work`, `alb_work`, `ad_work`, `mcast_work`) run on the
  bond's own ordered workqueue, only try rtnl and come back after a jiffy; a
  pending work holds a reference on its bond, and none is queued once the
  bond is closed. A workqueue is never freed: a new bond takes the one of a
  bond that is gone.
- `DeviceControl::configure` of a bond or MACsec device does not wait for
  `rtnl_lock`: a receive mode comes from the receive path or with a lock
  held. It tries rtnl; while another owner has it, or the device is being
  configured, the registry keeps the mode and a work passes it on
  (`rx_mode::defer`). The device above keeps account of what a lower one
  has, and tells one that answers -EBUSY later. Where nothing is left to do
  it later (a slave's release, its address and MTU, a MACsec device's close)
  it waits, at most 100 ms (`rx_mode::retry_busy`).
- MTU and address setters take rtnl before the transaction
  (`configures_under_rtnl`), and a transaction commits only what it changed.
  `packet_mc_add` and `packet_mc_drop` hold rtnl, not the socket's lock,
  while the device is told; a device that left meanwhile is -ENODEV.
- Enslave (`bonding::enslave`; `IFLA_MASTER`; `+<slave>` in
  `bonding/slaves`): -EPERM for an up slave, the bond itself or a CAN
  device, -EBUSY for a device with another master, an `rx_handler` or a
  macvlan on it, -EINVAL across namespaces. The slaves are all Ethernet
  devices or all of the type `ARPHRD_NONE` (another type is -EOPNOTSUPP): the
  first one gives the bond its type (`bond_take_type`: `NETDEV_PRE_TYPE_CHANGE`,
  which macvlan, ipvlan and a bridge refuse, -EBUSY; then
  `NETDEV_POST_TYPE_CHANGE`; the unicast and multicast addresses of the bond are
  flushed between the two), one of the other type is -EINVAL, and so is the
  type `ARPHRD_NONE` in 802.3ad mode. Devices of that type take no address:
  active-backup sets `fail_over_mac` to `active` with the first one, the other
  modes are -EOPNOTSUPP. When such a slave is unregistered as the last one, the
  bond goes too. The first slave gives the bond its address
  (`NET_ADDR_STOLEN`) unless one was set. The slave gets the bond's MTU,
  address (by `fail_over_mac`), VLAN ids and receive mode, and is opened; a
  step that fails undoes the ones before it. A bond can be a slave of
  another bond, not of itself through one (-EBUSY).
- Release (`release_slave`; `nomaster`; `-<slave>`; the slave's
  unregistration): the slave is closed and gets its own address and MTU
  back; a bond without slaves takes a random address again.
- VLAN ids: the bond filters both protocols
  (`NETIF_F_HW_VLAN_CTAG_FILTER`, `_STAG_FILTER`), so an id registered on it
  goes to every slave (`bond_vlan_rx_add_vid`), or to none when one refuses
  it. A slave remembers which ids it holds for the bond and gives back
  those. VLAN devices are made and deleted under `rtnl_lock`.
- `IFLA_MASTER` (`do_set_master`, also on creation): a device leaves its
  current master before it joins the new one; -EINVAL for no such device,
  -EOPNOTSUPP for one that takes no slaves.
- Options (`options`, `bond_opts[]`): one table for netlink and sysfs with
  each option's names, range, modes and state. -EINVAL for a value outside
  it, -EACCES in a mode that has no such option, -ENOTEMPTY with slaves,
  -EBUSY while up, -EPERM for a delay without `miimon`; netlink answers
  -ERANGE for an attribute shorter than its type.
- Link monitor (`bond_mii_monitor`, every `miimon` ms while the bond is
  up): a slave's link goes up, fail, down, back; `updelay`, `downdelay`
  and `peer_notif_delay` count its rounds. The up delay is ignored while no
  slave is usable. With `miimon` 0 a slave's link always counts as up.
- ARP and NS monitor (`arp`, `bond_arp_monitor`, every `arp_interval` ms, in
  balance-rr, active-backup, balance-xor and broadcast): takes the place of
  the MII monitor, each switching the other off. ARP requests go to up to 16
  `arp_ip_target`, neighbour solicitations to up to 16 `ns_ip6_target`, with
  the source address and VLAN tags of the route to the target, or from no
  address without a route; a target behind another device is skipped. In
  active-backup the active slave sends them and goes down after
  `arp_missed_max` and a half intervals without a frame; without an active
  slave the others probe in turn and the first that gets an answer takes
  over. In the other modes every slave probes. `arp_validate` counts, on the
  active slave, only answers of a target to an address of the bond, and on a
  backup the probes of the active slave (`filter`: any ARP or IPv6 frame);
  with `arp_all_targets` "all" the target silent for longest decides.
- Active slave (`bond_select_active_slave`): the primary by
  `primary_reselect`, else the current one, else the first of the highest
  priority, else the one whose up delay ends first. A change moves the
  bond's promiscuity, allmulti and address lists, applies `fail_over_mac`
  and raises `NETDEV_BONDING_FAILOVER`, `NETDEV_RESEND_IGMP`
  (`resend_igmp` times). The events of `rtnetlink_event`
  (`netlink_route::rtnetlink_event`) go out as `RTM_NEWLINK`, with
  `IFLA_EVENT` where they have a number, also for the VLAN devices on the
  bond; `NETDEV_JOIN` and `NETDEV_RELEASE` do not. On `NETDEV_RESEND_IGMP`
  the groups of the bond are reported again (`igmp`, `ipv6::mcast`).
- After a failover the peers are told (`NETDEV_NOTIFY_PEERS`)
  `num_peer_notif` times, `peer_notif_delay` apart: a gratuitous ARP
  request per IPv4 address and an unsolicited neighbour advertisement per
  IPv6 address of the bond and of the VLAN devices on it.
- Transmit: balance-rr gives each slave `packets_per_slave` frames in turn
  (0: at random) and IGMP to the active one; active-backup the active slave;
  balance-xor and 802.3ad hash by `xmit_hash_policy` over the slaves that
  can transmit; broadcast every slave. A slave's `queue_id`
  takes the frames of that transmit queue. Offloads are the slaves'
  intersection; one the chosen slave lost since is done in software.
- Receive (`bond_handle_frame`): a frame goes on as the bond's, with its
  VLAN tag. On an inactive slave a link-local one (LLDP) stays with the
  slave (`RxHandlerResult::Pass`) and the rest reaches only packet sockets
  bound to the slave (`RxHandlerResult::Exact`), unless `all_slaves_active`.
- Carrier while a slave's link is up; 802.3ad needs an active aggregator
  with `min_links` enabled ports (`lacp_strict`: that collect and
  distribute). Speed is the sum over the slaves that transmit, in broadcast
  the lowest.
- 802.3ad (`ad`, `bond_3ad.c`): each slave is a port and lends the bond one
  aggregator. While the bond is up the receive, periodic, selection, mux,
  transmit and churn machines run every 100 ms, and the receive machine for
  each LACPDU. LACPDUs are 124 byte frames from the slave's own address to
  01:80:c2:00:00:02, at most one per 300 ms, every 1 s or 30 s as the partner
  asks (`lacp_active` off: only to a partner that is active). A partner times
  out after 3 s (`lacp_rate` fast) or 90 s. A port of a partner that does not
  answer is an aggregator of its own; one of them is used. `ad_select`
  chooses the active aggregator: `stable` (kept until it has no port or
  partner), `bandwidth`, `count`, `actor_port_prio`. Only its ports, once
  they distribute, transmit; with `coupled_control` off a port collects
  before it distributes. `broadcast_neighbor` sends ARP and IPv6 neighbour
  discovery on all of them. `ad_actor_system`, `ad_actor_sys_prio` and
  `ad_user_port_key` are the actor's identity. A marker PDU is answered on
  the slave it came in on; other slow protocols are not touched.
- balance-tlb and balance-alb (`alb`, `bond_alb.c`): the active slave has the
  bond's address, each other slave its own (in balance-tlb the hardware of
  every slave takes the bond's), and a change of the active slave exchanges
  them. Unicast IP other than neighbour discovery is balanced: 256 entries by
  transmit hash (balance-alb: by destination address) each keep a slave, the
  one with the largest gap between speed and load, for 10 s; with
  `tlb_dynamic_lb` 0 the hash picks the slave. The rest goes through the
  active slave, and a frame on another one has that one's source address.
  Learning packets go out every `lp_interval` s.
- balance-alb also balances what it receives: ARP replies of the bond name
  the slave chosen for the client (one of 256 by address) and are repeated
  when that changes, 2 s after an ARP request of the bond (which teaches all
  stations the active slave's address), and when a slave comes or goes. The
  active slave is promiscuous for 10 s for the address of one that failed. A
  frame for a slave's address goes up with the bond's. The clients in a VLAN
  that leaves the bond are forgotten (`bond_alb_clear_vlan`).
- A slave's own options come in its `IFLA_INFO_SLAVE_DATA`
  (`bond_slave_changelink`): `queue_id`, `prio` (balance-tlb, balance-alb,
  active-backup; chooses the active slave again unless there is a primary)
  and `actor_port_prio` (802.3ad: its port's priority). A link message of a
  slave has `IFLA_INFO_SLAVE_KIND` "bond" and `bond_fill_slave_info`'s state,
  link, failure count, address, options and LACP states. The flags have
  `IFF_MASTER` for a bond and `IFF_SLAVE` for its slaves.
- Ioctls (`ioctl`, any socket): `SIOCBONDENSLAVE`, `RELEASE`, `SETHWADDR`,
  `CHANGEACTIVE` (`CAP_NET_ADMIN`), `SLAVEINFOQUERY` and `INFOQUERY`, also
  under their old `SIOCDEVPRIVATE` numbers, and `SIOCGMIIPHY` / `SIOCGMIIREG`,
  where a bond is PHY 0 with only the link bit. `SIOCBOND*` on a device that
  is no bond is -EOPNOTSUPP.
- `bond_fill_info`, `/sys/class/net/<bond>/bonding/*` (`BOND_SYSFS_ATTRS`),
  `/sys/class/net/<slave>/bonding_slave/*` (`BOND_SLAVE_SYSFS_ATTRS`, there
  while the device is a slave: `install_slave_sysfs_hook`) and
  `/proc/net/bonding/<bond>`, which only the bond's network namespace has,
  report the state in Linux's formats; sysfs
  and procfs show the LACP identities of both ends to a reader with
  `CAP_NET_ADMIN` only, and so does netlink for the actor's settings
  (`RtnlSlaveOps::admin_info`). `RTM_GETSTATS` has the LACPDU and marker
  counters of an 802.3ad bond and of each slave (`bond_fill_linkxstats`).

### Dummy devices (`dummy`, Linux `drivers/net/dummy.c`)

`ip link add <name> type dummy` creates an interface through the `dummy`
link kind (`dummy::DUMMY_LINK_OPS`, default name `dummy%d`, driver info
"dummy", carrier on from creation, a random locally administered address
— `NET_ADDR_RANDOM` — unless `IFLA_ADDRESS` sets one, `NET_ADDR_SET`; a
multicast/zero address is -EADDRNOTAVAIL, `eth_validate_addr`). There is
no `IFLA_INFO_DATA` and no `changelink`. Transmit discards the frame and
reports success, counted in the device statistics (`dummy_xmit`);
nothing is ever received. It has `IFF_NOARP` and no `IFF_MULTICAST`.
`IFLA_CARRIER` sets the carrier. `RTM_DELLINK` unregisters the device. Not yet:
the `numdummies` module parameter (remainder of #4078, with the
veth/bridge/vxlan kinds).

`ip link add link <lower> type macvlan` makes an Ethernet device with an address
of its own on another one, as `drivers/net/macvlan.c`
(`macvlan::MACVLAN_LINK_OPS`):

- `IFLA_MACVLAN_MODE` is `private`, `vepa` (the default), `bridge`, `passthru` or
  `source` (`EINVAL` for another). A `passthru` device is the only one of its lower
  device, and cannot become or stop being one (`EINVAL`).
  `IFLA_MACVLAN_FLAGS`, `IFLA_MACVLAN_BC_QUEUE_LEN` (1000) and
  `IFLA_MACVLAN_BC_CUTOFF` (1) can change at any time, and so can the list of
  senders of a `source` device (`IFLA_MACVLAN_MACADDR_MODE`; `EINVAL` for a device
  of another mode). A dump has all of them.
- The lower device has one `rx_handler` for all its macvlan devices (`EBUSY` for a
  device with another one). A frame for a running macvlan device's address goes
  round again as one of that device (`RxHandlerResult::Another`). Clones go through
  `softnet::netif_rx` as `Entry::Handed`, which keeps the metadata, the tag and the
  packet type. Broadcasts, and frames for groups that more than `BC_CUTOFF` macvlan
  devices joined, wait for a work in a queue; one that finds it full counts in the
  lower device's `rx_dropped`. A device gets the groups on its lists alone, which are
  those that it and its sockets joined.
- A running device's address, groups, `IFF_PROMISC` and `IFF_ALLMULTI` are on the
  lower device, and leave it when the device stops. An address that the lower
  device or another running macvlan device has is `EADDRINUSE`, when it is set or
  when the device is opened. A `passthru` device shares the lower device's address,
  and the lower device gets its own back when the macvlan device goes.
- The MTU is at least 68, at most the lower device's (`EINVAL`), and shrinks with
  it. Carrier, offloads and VLAN filter are the lower device's.

`ip link add link <lower> type ipvlan` makes a device that shares the address of
another one and is told apart by its IP addresses, as `drivers/net/ipvlan/`
(`ipvlan::IPVLAN_LINK_OPS`):

- `IFLA_IPVLAN_MODE` is `l2`, `l3` (the default) or `l3s`, and
  `IFLA_IPVLAN_FLAGS` `private` or `vepa`, not both (`EINVAL`). Both belong to the
  lower device: a new device or a change sets them for all of its ipvlan devices.
  Who changes them must administer the namespace of the lower device (`EPERM`).
- The lower device has one `rx_handler` for them (`EBUSY`), and an ipvlan device can
  have none (`EINVAL`) and no VLAN device (`EOPNOTSUPP`). A packet goes to the
  running device that has the address which it, its ARP request or its Neighbor
  Solicitation is for (`ifaddr::position_of`, `ipv6::addrs::holders_in`), with the
  packet type it had: the IP stack there drops one for another station.
- An address that another ipvlan device of the lower device has is `EADDRINUSE`
  for `add_ipv4`, `set_primary_ipv4` and `add_ipv6`.
- In `l2`, groups and broadcasts of both directions wait for a work in a queue of
  1000 frames. In `l3` and `l3s` the device is `IFF_NOARP` once it is up (`iface::flags`),
  what it sends is routed by the rules and tables of the lower device's namespace,
  with that device as the output device, and passes LOCAL_OUT and POST_ROUTING
  there; a broadcast is dropped. In `l3s` what arrives passes PRE_ROUTING and
  LOCAL_IN of the lower device's namespace, and is routed and delivered in the
  ipvlan device's (`ipvlan::l3_rcv`, `ipv6_stack::rx_l3s`). Both hold for IPv4 and
  IPv6. LINUX-GAP: the mark of a packet is not known to those rules.
- The MAC address cannot be set (`EOPNOTSUPP`). `dev_id` tells the devices apart, and
  is in the middle of the interface identifier of an autoconfigured IPv6 address.
  MTU, carrier and offloads follow the lower device, and the device goes with it.

Software devices give received frames back to the stack through
`softnet::netif_rx` (`netif_rx`, `gro_cells_receive`): a veth end, a VXLAN or
WireGuard device's inner frame, a packet an SA hands to loopback or to an xfrm
interface of another namespace. The first frame on a CPU is received inside
the call; one that arrives while that runs waits in the CPU's backlog (at most
`NETDEV_MAX_BACKLOG` frames, then dropped and counted on the device) and is
received after it, `dev_weight` = 64 per round, the rest by a task on that
CPU. A round is not preempted. The kernel stack in use therefore does not
grow with the number of devices or headers a frame goes through, nor with the
depth of the caller: a round runs on the CPU's own stack for it
(`memory::softirq_stack`, Linux `do_softirq_own_stack`). A frame that comes
while a task has taken that stack for another CPU's backlog waits for a task.
A caller that waits and polls the devices itself (`iface::drain_pump`) does it
as such a round, on the same stack. So does an ESP packet that goes out over a
TCP connection (`softnet::queue_esp_in_tcp`, Linux `xfrm_trans_queue_net`).
Transmits
that lead into another device's transmit nest at most 1 +
`XMIT_RECURSION_LIMIT` (8) deep per task (`dev_xmit_recursion`); past that, or
with less than 16 KiB of the stack left, a task's or that one, the transmit fails and is
counted as dropped.

Bridge and VXLAN forwarding tables age: an address not seen for
`IFLA_BR_AGEING_TIME` / `IFLA_VXLAN_AGEING` (300 s) leaves within 10 s after
that; entries an administrator added stay. `IFLA_BR_FDB_MAX_LEARNED` limits
what a bridge learns (`IFLA_BR_FDB_N_LEARNED` reports the count) and
`IFLA_VXLAN_LIMIT` all entries of a VXLAN device (`-ENOSPC` when adding past
it); both default to 0, no limit, as on Linux. All tables together learn at
most 2^20 addresses; further ones are flooded. A bridge keeps 4096 multicast
groups (`BR_MULTICAST_DEFAULT_HASH_MAX`), whose memberships expire after
260 s; one more group turns snooping off.

A bridge with `IFLA_BR_MCAST_SNOOPING` (the default) overhears IGMP and Multicast
Listener Discovery (`bridge::multicast`, `br_multicast_rcv`): reports of every version
and leaves tell it which ports, and whether the bridge device itself, want a group, and
queries, PIM hellos and router advertisements (RFC 4286) behind which ports a router is,
for 255 s. While a querier of the family is there, and hosts have had the time to answer
it, a frame for a group goes to those ports alone, and one for a group that nobody wants,
or a report of version 1 or 2, to the routers alone; 224.0.0.0/24 and ff02::1 go
everywhere, and so does every group without a querier. The answer to a query for a group
is waited for twice its delay. A message that is not sound is dropped. Groups end with
their port; those that an administrator added stay while it is only disabled.

With `mcast_querier` the bridge asks itself, out of each port that is not blocked and for
its own device, `mcast_startup_query_count` times at the start and then every
`mcast_query_interval`, but not while another querier is there (the one with the lowest
address counts). `mcast_igmp_version` 3 and `mcast_mld_version` 2 make sources count: each
that a port wants of a group has an entry of its own, a frame goes to the ports that want
its source, those behind a port are asked before a source or a group ends, and a port with
`fast_leave` keeps which host wants what (`mcast_eht_hosts_limit`). The times, counts,
`mcast_router` of the bridge and of a port, `mcast_hash_max`, `mcast_max_groups`,
`mcast_to_unicast` and `mcast_stats_enabled` (`ip link xstats type bridge`) are in effect
too. Timers are over within 64 ms after their time. `mcast_hash_max` is the limit of each
bridge alone. The groups are charged by the page to the memory cgroup of who made the bridge,
so `memory.max` is that of all that somebody makes; a group past it is refused (`ENOMEM`).

`RTM_NEWMDB` and `RTM_DELMDB` (`netlink_route::mdb`, `br_mdb_add`, `br_mdb_del`, with
`NLM_F_BULK` `br_mdb_del_bulk`) change groups with their source, filter mode, source list
and protocol, `RTM_GETMDB` has one group or all of them with the time that is left and the
ports with routers, in messages of about 8 KiB, and `RTNLGRP_MDB` hears of every change.
`/sys/class/net/<bridge>/bridge/` has the files of `br_sysfs_br.c` that the bridge has a
value for, and `/sys/class/net/<bridge>/brforward` its forwarding table as `struct
__fdb_entry`, the addresses of the ports first (`bridge_sysfs_forward`). `group_addr` is where
BPDUs go and come from: 01:80:c2:00:00:0X but for 1 to 3. With `no_linklocal_learn`, the first
bit of `IFLA_BR_MULTI_BOOLOPT`, the senders of link-local frames are not learned. `gc_timer` is
the time until the bridge looks for addresses that were not seen for its ageing time
(`br_fdb_cleanup`, `bridge::gc_pass`): 100 ms after it is up, at once when that time is set,
and then when the next address is due, 10 ms or more later.
Listeners of `RTNLGRP_NEIGH` hear of an address that a bridge learns or somebody enters,
that moves to another port or that leaves the table (`fdb_notify`), and the same of the
addresses of a VXLAN device with the host that each is behind (`vxlan_fdb_notify`).
LINUX-GAP: `mcast_vlan_snooping` cannot be turned on, as a port has one VLAN, and
`vlan_protocol` and `vlan_stats_*` have no file.

### Bridge ports (`bridge::port`, Linux `br_setport`)

`ip link set <port> type bridge_slave <options>` sets the options of a bridge
port and link messages report all of them (`IFLA_INFO_SLAVE_DATA`,
`br_port_fill_attrs`). In effect are the state, path cost, priority, `hairpin`,
`guard`, `root_block`, `fast_leave` (a leave ends the membership of the port at once),
`learning`, `flood`, `mcast_flood`, `bcast_flood`, `isolated` and `fdb_flush`.
`mcast_router`, `mcast_max_groups`, `mcast_eht_hosts_limit` and `mcast_to_unicast` too.
The others (`locked`, `mab`, `proxy_arp`, `neigh_suppress`, `backup_port`, ...) are -EOPNOTSUPP for another value than their
default. Errnos are Linux's: -ERANGE for a cost outside 1..65535, a priority
above 63 or a short attribute, -EINVAL for no state, -EBUSY for a state while
STP runs, -ENETDOWN for one of a port that is down. Without `cost` a port's
cost follows its link's speed (`port_cost`). Ports are numbered from 1; a port
identifier is the priority in the upper 6 bits and the number in the lower 10.
A bridge that was given no address has the lowest one of its ports; before the
first one joins, its identifier has none. The bridge holds a promiscuity and an
allmulti reference on a port while it is one, and the driver takes every frame.
LINUX-GAP: a driver that does not look at the receive mode does not; of those,
r8152 filters by its own address, so a port on it hears BPDUs but no frame for a
station behind the bridge. A device that is not Ethernet or has no valid address
cannot be a port (-EINVAL), nor can a bridge (-ELOOP). A port whose device goes
away waits at most 100 ms for rtnl: closing the files of a dead task may leave
nothing to yield to its holder. Without it no NETDEV_CHANGEUPPER is sent.

Frames to the reserved group addresses 01-80-C2-00-00-0X are not forwarded; the
port's own stack gets them (802.1X, LLDP). BPDUs are forwarded while STP is off,
`group_fwd_mask` names others to forward (-EINVAL for BPDUs, pause frames and
LACPDUs), and pause frames are dropped.

### Spanning tree (`bridge::stp`, Linux `br_stp.c`, `br_stp_if.c`, `br_stp_timer.c`)

One state machine (`Stp`) decides the states of the ports, with and without
STP. A port without a link, or of a bridge that is down, is disabled: it forgets
what it learned and its multicast groups, and the root and designated ports are
chosen again. With a link it is listening, learning and forwarding, each for the
forward delay; without STP it forwards at once. The bridge has carrier while a
port forwards. Every change of a port's state is told in a link message of the
bridge family, and so is its end, also when its device goes away.

With `stp_state 1` the bridge sends BPDUs from its designated ports every hello
time and after a better one came in, one a second and port at most
(`BR_HOLD_TIME`), takes part in the election of the root, passes changes of the
topology on (TCN) and ages addresses faster meanwhile. A blocked port takes over
when the BPDUs it hears are older than the maximum age or the root port loses
its link. `guard` disables a port that hears a BPDU until its link comes back;
a `root_block` port that hears a better root listens, and forwards again after
twice the forward delay without one. `stp_state 0` leaves blocked ports as they
are until their BPDUs are too old, as Linux does. `hello_time` (1 to 10 s),
`max_age` (6 to 40 s) and, while STP runs, `forward_delay` (2 to 30 s) are
-ERANGE outside these limits. One kernel timer, armed for the earliest deadline,
serves all bridges. There is no user space STP (`/sbin/bridge-stp`,
`IFLA_BR_STP_MODE`).

`bridge link` works too (`netlink_route::bridge`): `RTM_GETLINK` of the bridge
family dumps the ports (`br_fill_ifinfo`: `IFLA_PROTINFO`, and with
`RTEXT_FILTER_BRVLAN` the VLAN a port joined with), `RTM_SETLINK` sets the same
options from `IFLA_PROTINFO`, or a state from one that is not nested
(`br_setlink`), and each change is told to `RTNLGRP_LINK`
(`br_ifinfo_notify`). `self`, the switch inside a NIC, is -EOPNOTSUPP, whatever
its `IFLA_BRIDGE_MODE`, as no driver has one. So are changes of a port's VLANs,
`RTM_DELLINK` of this family included: NARF keeps one VLAN per port.

`/sys/class/net/<port>/brport/` has the options and the state of a port
(`br_sysfs_if.c`) with a link `bridge`, and the bridge's `brif/` a link to it by its
visible name;
options NARF does not have get no file. A write needs CAP_NET_ADMIN, takes a
number as `simple_strtoul` does (-EINVAL without a digit) and has the limits of
the netlink option.

### TUN/TAP devices (`tun_pi`, Linux `drivers/net/tun.c`)

`tun_set_iff(name, flags, &TunCaller) -> (id, name)` runs under `rtnl_lock` in
the network namespace the tun file was opened in. A device of that namespace is
attached to: -EBUSY with `IFF_TUN_EXCL`, -EINVAL for another kind or another
`IFF_MULTI_QUEUE`, -EPERM when it was given to a user or group the caller is not
(`tun_permitted`; CAP_NET_ADMIN over the namespace passes, and a device given
to nobody takes it), -EBUSY when a single-queue device has its file, -E2BIG
past 256 files. Otherwise the device is created, which needs CAP_NET_ADMIN
(-EPERM) and a name `dev_valid_name` takes (-EINVAL). The id is that of the
attached file. `tun_detach(id)` ends an attachment: the packets queued for the
file go, and with the last file the device unless `tun_set_persist` kept it; a
kept device has no carrier until a file attaches again. Flags that mean nothing are
ignored, `TUNSETIFINDEX` asks for the number of a new device, and only the first
file of a device says how its packets are framed and whether it has a carrier. The
devices of a network namespace are deleted with it. `RTNLGRP_LINK`
gets an `RTM_NEWLINK` for a device created and an `RTM_DELLINK` for one removed.

Each attached file is one queue. A frame goes to the queue that the program of
`TUNSETSTEERINGEBPF` chooses, else to the file that wrote the flow's last packet
in the last three seconds, else to one by the flow's hash; the last file takes
over the queue of one that leaves. A queue's ring holds `tx_queue_len` packets,
`TUN_READQ_SIZE` (500) for a new device; `tun_device_event` resizes the rings and
keeps the oldest packets. A full ring drops the frame, unless the device has
`IFF_BACKPRESSURE`: then it has a transmit-queue contract (`txq::TxBackpressure`),
the ring that fills stops its queue, frames wait in the qdisc, and the queue goes
on when half of the ring or all of it was read.

`tun_net_xmit` runs the filters in this order: the addresses of `TUNSETTXFILTER`
(eight compared, multicast ones past them by hash; taps only), the classic
program of `TUNATTACHFILTER` (taps only; not for a file attached with
`IFF_NOFILTER`, which is the bit of `IFF_NO_PI`), and the socket-filter program of
`TUNSETFILTEREBPF`. A program answers how many bytes are kept, 0 to drop.
`TUNGETFEATURES` lists the `TUNSETIFF` flags there are.

With `IFF_VNET_HDR` a `struct virtio_net_hdr` (`vnet_hdr`) stands before each
packet, in the `TUNSETVNETHDRSZ` bytes (10 or more; those past the known part are
skipped in a write, `tun_write_layout`, and zero in a read) and the byte order of
`TUNSETVNETLE` / `TUNSETVNETBE`. `TUNSETOFFLOAD` says what the readers do
themselves (`TunOffloads::new`: a bit that is unknown or lacks the one it builds on
is -EINVAL). It sets the device's `OffloadCapabilities`; a frame that still asks for
more than the readers take is cut (`gso::segment`) or summed before it is queued.
A reader of UDP tunnels has a header of 24 bytes with the places of the headers. A
forwarded frame whose checksum was verified is `VIRTIO_NET_HDR_F_DATA_VALID`.
A writer's header is held against the packet (`VnetHdr::offload`,
`__virtio_net_hdr_to_skb` and `virtio_net_hdr_tnl_to_skb`): -EINVAL for a length,
offset, kind or size that does not fit. What it leaves to be done is done before
the stack has the packet, since no received frame here has work left: TCP and UDP
segments, IP fragments of a UDP datagram, and both inside a UDP tunnel if the
header has 24 bytes. LINUX-GAP: XDP therefore runs for each segment.

What a file with `IFF_NAPI` writes goes through the backlog and software GRO, any
other write straight to the stack. With `IFF_NAPI_FRAGS` too (a tap, and
CAP_NET_ADMIN in the initial user namespace) each buffer of a `writev` past the
first is a fragment of 1 to 4096 bytes, at most 17 of them. `tun_set_queue` takes a
file's queue away and gives it one again; without one it reads nothing and keeps
the device, and its writes are -EBUSY with `IFF_NAPI`. `IFF_NO_CARRIER` and
`tun_set_carrier` set the carrier. A write to a device that is down is -EIO. The
first packet of an empty ring wakes who waits for the file. A header that does not
fit its packet counts in `rx_frame_errors`.

What a file wrote and the stack is not done with counts against `TUNSETSNDBUF`
(`WriteCharge`): a full buffer is -EAGAIN, a blocking writer waits, and `POLLOUT`
takes half of it free. `TunCaller::fasync` is the list of who gets a signal for the
file (`O_ASYNC`): it is told `POLL_IN` of each packet and `POLL_OUT` of room after
somebody was told that there is none. A packet with a time stamp request is stamped once it is
past the filters (`skb_tx_timestamp`).

A tun device proper is `iface::DevType::POINT_TO_POINT` (`ARPHRD_NONE`, no
address, no link header): packet sockets see its packets from the IP header on.
`TUNSETLINK` changes the type while the device is down. `tun_dev` has the rest of
what a device says of itself: `SIOCGIFHWADDR` / `SIOCSIFHWADDR`, the link kind
`tun` (`IFLA_TUN_*`, deletable, -EOPNOTSUPP to make), the sysfs files `tun_flags`,
`owner` and `group`, and `tun_ethtool_ops` (message level, channels, `rx-frames`,
link settings). `iface::dev_change_carrier` (`IFLA_CARRIER`, and
`iface::attrs::store` for the sysfs file `carrier` of a device that is up) reaches `ndo_change_carrier` of tun and dummy
devices and is -EOPNOTSUPP for any other.

A packet that software GRO merged is routed or bridged whole
(`gso::Merged::tx`) and cut into the segments it was made of by the device it
leaves by, or for it if that cannot (`ip_finish_output_gso`). Each segment has to
fit the MTU.

`iface::try_register*` refuse a `%d` template whose name would pass `IFNAMSIZ`
with -ENFILE.

### CAN devices and PF_CAN (`can`, Linux `net/can`, `drivers/net/can`)

CAN controllers register through `can::register_device` as `can%d`
netdevs (`ARPHRD_CAN`, MTU 16 classic / 72 FD, down at registration);
`IFF_UP`/`IFF_DOWN` reach the driver's `CanDevice::set_up` with the
configured nominal/data bitrates (`can::set_bitrate`, refused while
up), and carrier follows administrative state and bus-off
(`can::report_state(uid, state)`, which also tells the sockets).
Received frames enter via `can::deliver_rx(uid, frame)`. The sockets
are those of the initial network namespace: one bound to a device
that ends or leaves it gets `ENODEV` and is unbound, and one whose
device is down at the bind or goes down gets `ENETDOWN`. The socket
surface is the whole registered `PF_CAN` family (`can_create`
errnos for the reserved TP16/TP20/MCNET numbers): `CAN_RAW`
(bind by `sockaddr_can` ifindex, 0 = all devices; frame-sized
send/recv, `can_frame` 16 B / `canfd_frame` 72 B; `SOL_CAN_RAW`
filters, error filter, loopback, receive-own, FD frames),
`CAN_BCM` (connect, cyclic TX tasks with count/interval phases,
RX content/mux filters with throttle and absence timeout),
`CAN_ISOTP` (ISO 15765-2 single/first/consecutive/flow-control
frames, classic and FD link layers, extended addressing,
padding, broadcast modes, `SOL_CAN_ISOTP` options) and
`CAN_J1939` (static and NAME-claimed addressing, bind/connect/
filter/promisc, TP BAM/RTS-CTS and ETP transport, `SOL_CAN_J1939`
options), all with Linux delivery semantics. BCM and J1939 share a
protocol timer of 1 ms (`can::tick`); ISO-TP has a high-resolution one, armed for
the first time that any of its sockets waits for. An ISO-TP message has at most 8300 bytes, the
default `max_pdu_size`; an empty or a longer one is `EINVAL`, and an announced longer one is
refused with an overflow flow-control frame. One frame of it is on its way at a
time: the echo of a consecutive frame, which comes when the controller has taken
it, sends the next one, after the pause of STmin and `frame_txtime` (50 us unless
set) counted from there; the end of a block waits for the next flow control. A
frame whose echo does not come within 2 s and a flow control that does not come
within 1 s end the transfer with `ECOMM`, and an overflow status with `EMSGSIZE`.
`CAN_ISOTP_WAIT_TX_DONE` makes the send wait for the end and return its error; a
close waits for a message on its way until a signal comes. A J1939 message has at most
7 * 0xffffff bytes (`EMSGSIZE`; a broadcast of more than 1785 `EDESTADDRREQ`). A
receiver collects one in pages, and refuses one of more than 4 MiB less 320 bytes,
which Linux has no buffer for, or for whose data there is no memory, with reason 2
(`J1939_XTP_ABORT_RESOURCE`). A receive queue takes messages until it holds
`SO_RCVBUF` bytes, so the last may go over. A
J1939 clear-to-send for packet 0, or for more
packets at once than the message has (255 of an extended one), cancels the
transfer: the peer gets an abort with reason 5 (`J1939_XTP_ABORT_FAULT`) and
the sender's socket `ENOTRECOVERABLE`. One on top of another that nothing was
sent for cancels it too, with reason 8 (`J1939_XTP_ABORT_DUP_SEQ`) and `EPROTO`;
one for no packets holds the transfer for 550 ms. A clear-to-send for a message
that is not being sent is refused with reason 14 and changes nothing
(`j1939_xtp_rx_cts_one`, `j1939_xtp_rx_cmd_bad_pgn`). A receiver grants what is
left of the message, at most what the request-to-send allows and 255 packets,
and an extended grant names its first packet. A sender whose transfer the peer
aborts, or that times out, gets the errno of the reason
(`j1939_xtp_abort_to_errno`). A socket holds one J1939 receive session per
address pair and transport (`j1939_session_match`): while it runs, a
request-to-send for another message is refused with reason 1, and one for the
same message ends it (`j1939_xtp_rx_rts_session_active`). Messages of up to 1785
bytes take TP and longer ones ETP; a request for the wrong one is refused with
reason 5. Protocol frames that the controller has no room for (`ENOBUFS`) wait
in their order and are tried again every millisecond, for up to a second; then
they are dropped and the interface's J1939 sends end with `ENETUNREACH`
(`j1939_tp_txtimer`). The in-tree controller is Bosch M_CAN
(`drivers/net/src/m_can.rs`, DT `bosch,m_can`).

### WireGuard devices (`wireguard`, Linux `drivers/net/wireguard`)

`net::wireguard` is the WireGuard device and its generic-netlink family.
The wire codec is clean-room from the whitepaper and wireguard.com.
`noise`, `cookie`, `timers`, `device` and `netlink` follow the protocol
documents and Linux `drivers/net/wireguard/` (Copyright (C) 2015-2019
Jason A. Donenfeld, GPL-2.0) and are GPL-2.0-only derived works;
`allowedips`, `replay`, `ratelimiter`, `addr` and `primitives` are NARF's
own code with the driver's observable behaviour.

- *Link kind* `wireguard` (`device::WG_LINK_OPS`, registered by
  `link_ops::ensure_builtin`): `ip link add <name> type wireguard` creates
  the device in the sender's namespace (`device::create(name, net_ns_id,
  mtu, ifindex)`), default MTU 1420, `MIN_MTU`..`MAX_MTU` (68..65475)
  else -EINVAL; no `IFLA_INFO_DATA`. The device is of the type `ARPHRD_NONE`
  (§ flags of a device) and Ethernet-framed in the stack, with a random local
  address there that programs do not see; `arp_cache::lookup` /
  `ipv6::ndp::neigh_lookup_in` answer its neighbours at once
  (`device::noarp_ha`, Linux `IFF_NOARP`).
- *Socket namespace* (`creating_net`): the namespace the device was
  created in holds its UDP port, also after the device moves; `ndo_open`
  binds the port there (0: random) and sends the persistent keepalives,
  `ndo_stop` drops every session, handshake and staged packet. When that
  namespace goes (`release_network_namespace` → `device::netns_pre_exit`)
  a device still in it is unregistered and one elsewhere loses its socket
  (open then fails -ENODEV). Outer datagrams enter through
  `device::encap_rcv_v4` / `encap_rcv_v6`, called by `udp_sock::deliver_in`
  and `ipv6_stack::handle_udp6` before the socket table (Linux
  `encap_rcv`); a route back into a `wireguard` device is -ELOOP.
  `fwmark` marks the outer packets, and the rules lead them by it.
- *Data path*: transmit routes by allowed IPs (no peer: tx error; no
  endpoint: tx error), stages at most 128 packets per peer while a
  handshake runs, pads to 16 under the MTU and encrypts with no device
  lock held; receive decrypts in the UDP receive path, checks the replay
  window after authentication, roams the endpoint, and delivers only a
  packet whose source the peer's allowed IPs contain (else rx error).
  Handshake messages go to one workqueue item (`system_unbound_wq`); a
  backlog of 512 or one within the last second means "under load":
  MAC2 / cookie replies and the per-source rate limiter (20/s, burst 5).
  No ephemeral key and no cookie nonce is made before the random pool is
  seeded: Linux waits for it, here the initiation is tried again by the
  retransmit timer.
- `device::expire_all_sessions` (`wg_vm_notification`) stops sending on every
  current session, gives up every handshake under way and lets the next one
  start at once. The boot code registers it for a copied virtual machine
  (`csprng::register_vmfork_notifier`).
- *Timers* (`timers::PeerTimers`): the whitepaper table — retransmit
  after Rekey-Timeout + jitter, give up after 18 retries, keepalive after
  Keepalive-Timeout, new handshake after Keepalive + Rekey-Timeout of
  silence, zero keys after 3 × Reject-After-Time, persistent keepalive —
  driven by one kernel timer per peer at its next deadline.
- *Generic netlink*: family `wireguard`, version 1, id
  `netlink::WG_GENL_ID` (0x1F, resolved by name), registered from
  `netlink_generic::build_one`. `WG_CMD_GET_DEVICE` (dump,
  `GENL_UNS_ADMIN_PERM`) and `WG_CMD_SET_DEVICE` (do,
  `GENL_UNS_ADMIN_PERM`) with Linux's attribute set, policies and errnos:
  exactly one of `WGDEVICE_A_IFINDEX` / `IFNAME` (-EBADR), -ENODEV,
  -EOPNOTSUPP for another kind, -EPFNOSUPPORT for a protocol version other
  than 1, listen port / fwmark needing `CAP_NET_ADMIN` over the socket
  namespace (-EPERM), `WGDEVICE_F_REPLACE_PEERS`, `WGPEER_F_REMOVE_ME`,
  `WGPEER_F_REPLACE_ALLOWEDIPS`, `WGPEER_F_UPDATE_ONLY`,
  `WGALLOWEDIP_F_REMOVE_ME`. The dump puts one message per pass; a peer
  list or one peer's allowed IPs that do not fit continue in the next
  message (the peer's public key repeated), as `wg` expects;
  `DumpSkb::tailroom()` gives a dumpit the space left. Request
  attributes holding keys are zeroed after use.

### Receive pumps in softirq context (`napi`)

A NIC queue's receive pump runs the way Linux runs NAPI from
`__do_softirq` on IRQ exit. `napi::rx_pump_spec(cpu)` is the pump's task
spec: pinned to the CPU the queue's vector is delivered to,
`WorkKind::SoftIrq`, and `SchedClass::Interactive`, so the strict-class
dispatcher runs it ahead of that CPU's Default-class tasks.
`napi::rx_deferral_spec(cpu)` is its deferral task, the ksoftirqd role:
the same CPU and work kind, `SchedClass::Default`.

`napi::softirq_run(poll, complete, handoff, now_ns)` is one run from one
IRQ wake. `poll` is one NAPI poll of at most `DEFAULT_BUDGET` frames,
returning the frames processed and whether the ring still holds work;
`complete` is `napi_complete_done` plus the driver's interrupt re-enable,
called only when a poll left the ring empty, and returns whether work
landed meanwhile (the run polls again). While work is left the run yields
to its own class between polls and accounts each poll in a
`SoftirqBudget`: a round ends after `NETDEV_BUDGET` (300) packets or
`NETDEV_BUDGET_NS` (2 ms), and the run ends after `MAX_SOFTIRQ_RESTART`
(10) rounds or `MAX_SOFTIRQ_TIME_NS` (2 ms). It then returns
`SoftirqEnd::Deferred` with the queue handed over through `handoff`
uncompleted, so the driver does not re-enable its interrupt; otherwise
`SoftirqEnd::Completed`.

`SoftirqHandoff` is the queue's ownership between the two tasks
(`NAPI_STATE_SCHED` held across `wakeup_softirqd`): `defer` and
`hand_back` publish the owner with Release and wake the other side;
`taken` and `returned` resolve once the deferral task or the pump holds
the queue. Exactly one of the two polls the queue at a time.
`napi::deferral_run(poll, handoff, now_ns)` is the deferral task's turn:
polls in runs under the same `SoftirqBudget`, yields the CPU between
runs (`cond_resched`), and hands the queue back when a poll leaves the
ring empty; the pump's next run completes it.

The igc, igb and e1000 receive pumps use this model.

A pump without softirq bounds follows its vector with
`narf_interrupts::irq_thread::spawn_irq_thread`. One without a vector polls
on the CPU that `napi::polled_pump_cpu()` picks when the device comes up, with
the spec `napi::polled_pump_spec()`. It stays there: what GRO holds between two
polls belongs to a CPU, so a pump that moved would reorder flows. No receive
pump runs with the any-CPU default.

`napi::PollGate` keeps the pump and the control path (reset, suspend, resume)
of a device apart when they run on two CPUs, as `napi_disable` does. The pump
calls `enter()` for each pass and skips it on `None`; the pass ends when the
result is dropped, before any `.await`. The control path calls `stop()`, which
waits for a pass under way and keeps the pump out until its result is dropped.

### 3.8 Kernel TLS record layer (`ktls`)

`narf_net::ktls` is the socket-free half of Linux's `net/tls` software
path (v7.3): uapi constants (`SOL_TLS`, `TLS_TX` … `TLS_TX_MAX_PAYLOAD_LEN`,
`TLS_SET/GET_RECORD_TYPE`, versions, `TLS_CIPHER_*` 51–58) and
`cipher_desc(cipher)` (Linux's `tls_cipher_desc`: iv / key / salt / tag /
rec_seq sizes, crypto-info length, crypto API name).

- `validate_conf(optval, this, alt) -> Result<(&CipherDesc, update), ConfError>`:
  the checks `do_tls_setsockopt_conf` runs before any crypto, in Linux's
  order (short → `EINVAL`; a configured TLS 1.2 direction → `EBUSY`; a
  rekey must keep version and cipher; `validate_crypto_info`; length must
  equal the cipher's struct). `ConfError::rekey` marks the
  `Tls{Tx,Rx}RekeyError` cases.
- `RecordCipher::new(desc, optval)` allocates and keys the AEAD with
  `narf_crypto::api::alloc_aead(desc.alg)` (`gcm(aes)`, `ccm(aes)`
  with Linux's 16-byte IV, `rfc7539(chacha20,poly1305)`; SM4 / ARIA
  resolve only if registered, else `ENOENT`) — like Linux's
  `crypto_alloc_aead(name, 0, 0)` the best implementation, which may be an
  offload engine (`async_capable()`); `new_with_driver` picks one by
  driver name. `seal(type, data) -> Sealed { wire,
  seq_wrapped }` frames one record (TLS 1.2 AES: nonce = salt + the 8-byte
  crypto_info IV, sent as the explicit nonce and incremented per record,
  13-byte AAD; TLS 1.3 and ChaCha20: nonce = IV XOR sequence;
  TLS 1.3: outer type 23, inner type byte, 5-byte AAD). `open(record) ->
  Opened { content_type, data, padded }` reverses it (`EBADMSG` on
  authentication failure or an all-zero TLS 1.3 plaintext); both poll an
  asynchronous engine to completion. `seal_async` / `open_async` submit
  without waiting (`PendingSeal` / `PendingOpen`, the sequence advances at
  submission). `frame_plain(type, data)` frames a record for a NIC
  (header, explicit nonce, plaintext, zero tag; TLS 1.2), `open_decrypted`
  accounts for a record the NIC decrypted, `keystream(record)` is the GCM
  keystream `tls_device_reencrypt` needs.
  `crypto_info()` is the `getsockopt` read-back with the live IV and
  sequence. Keys, IVs and plaintext are `Zeroizing`.
  `CipherDesc::offloadable()` is Linux's flag (AES-GCM-128/256).
- `parse_header(prot, buf) -> Result<Option<len>, errno>` is
  `tls_rx_msg_size`: waits for `prepend_size` bytes; `EMSGSIZE` past
  2^14 + overhead, `EBADMSG` below tag (+ explicit nonce), `EINVAL` for a
  version other than `03 03`.
- `stats`: the per-namespace `LINUX_MIB_TLS*` counters and
  `render(ns)` for `/proc/net/tls_stat` (`%-32s\t%lu` in `tls_mib_list`
  order).
- `async_crypto` (`tls_sw`'s asynchronous path): `TxQueue::new(waker)`,
  `submit(cipher, type, data)`, `ready()` (completed records at the head,
  in submission order; the first failed completion latches its errno and
  empties the queue), `pending()` (`encrypt_pending`), `wait()`
  (`tls_encrypt_async_wait`). `RxBatch::new(waker)`, `submit(cipher,
  record)`, `pending()` (`decrypt_pending`), `wait(ns)` (results in record
  order; `EBADMSG` counts `TlsDecryptError`). `rx_async_capable(cipher)`:
  asynchronous AEAD and not TLS 1.3. The waker is the completion callback.
- `device` (`tls_device.c`, `tls_device_fallback.c`):
  `NETIF_F_HW_TLS_{TX,RX}{,_BIT}` (53/54), `OffloadDir`, `SyncType`
  (`TLS_OFFLOAD_SYNC_TYPE_*`), `RESYNC_REQ*`, the resync intervals. A
  driver implements `TlsDevOps` (`tls_dev_add(netdev, ctx, dir,
  crypto_info, start_tcp_sn)`, `tls_dev_del`, `tls_dev_resync(netdev, ctx,
  seq, rcd_sn, dir)`, and `tls_dev_xmit(netdev, ctx, seq, payload)` — the
  TLS step of its `ndo_start_xmit`, since NARF's transmit hook carries no
  socket) and installs it with `set_tlsdev_ops(name, ops)`
  (`clear_tlsdev_ops`, `has_tlsdev_ops`); a netdevice notifier
  (`tls_device_init`, at network init) refuses TLS features without ops
  (`NETDEV_REGISTER` / `FEAT_CHANGE`) and runs `tls_device_down(uid)` on
  `NETDEV_DOWN` / `NETDEV_UNREGISTER` (TX to the fallback, RX degraded,
  driver contexts deleted, ops dropped when the device ends). `TlsDevCtx::new(ns, flow)` is a socket's context;
  `set_tx_offload(dev, info, write_seq)` / `set_rx_offload(dev, info,
  copied_seq)` follow `tls_set_device_offload{,_rx}` (`EEXIST`,
  `EOPNOTSUPP` without the feature bit / ops, not TLS 1.2, or the other
  direction on another device or on one that went down
  (`tls_device_can_attach`), `EINVAL` non-GCM TX or device down, the
  driver's errno; a device that goes down while the driver installs the
  keys takes the context down too, as under `device_offload_lock`) and count
  `Tls{Tx,Rx}Device` / `TlsCurr{Tx,Rx}Device`; `cleanup_tx` / `cleanup_rx`
  release them. TX: `tx_push(ctx, cipher, type, data)` (plaintext record
  onto the record list), `push_record`, `clean_acked(seq)`,
  `tx_sync_info(seq)` (record and its bytes before a retransmitted
  segment, for driver resync dumps), `tx_resync_request` /
  `tx_resync_pending`, `sw_fallback(seq, payload)`, and
  `validate_xmit(dev, seq, payload)` (device step on the bound device,
  else fallback; `Ok(None)` pass, `Err` drop). RX: `mark_decrypted(seq,
  len)` (the driver's `skb->decrypted`), `rx_resync_request(seq)`,
  `rx_resync_async_{start,end,cancel}`, `set_resync_type`,
  `rx_resync_new_rec(len, seq, rcd_sn, inq)`, `rx_decrypted(seq, len,
  rcd_sn, inq) -> RxVerdict { Decrypted, Encrypted, Mixed }`, and
  `rx_record(ctx, cipher, seq, record, inq)` (open without the AEAD,
  re-encrypt a mixed record then decrypt, or decrypt).
  `device_model` (kernel-test builds) is a software kTLS NIC for tests.
- `info` (`tls_get_info`): `TLS_INFO_*`, `TLS_CONF_{BASE,SW,HW,HW_RECORD}`,
  `TlsInfo`, `tls_get_info(&TlsInfo)` (the `INET_ULP_INFO_TLS` nest) and
  `ulp_info_attr` (the whole `INET_DIAG_ULP_INFO` attribute).
  `netlink_diag::UserSockets::tcp_ulp_info` supplies it per TCP record
  when the request asks for `INET_DIAG_INFO` (Linux reports it to
  `CAP_NET_ADMIN` requesters only; the caller picks the function).

TCP (`tcp_stack`): `Tcb::tls_tx` holds the TX offload context; every
data segment's payload goes through `validate_xmit` in `build_tcb_frame`
before checksumming and ACKs call `clean_acked`. `set_tls_tx(id, ctx)`
installs it, `tls_sock_info(id) -> TlsSockInfo { net_ns_id, write_seq,
copied_seq, inq, egress, flow }` is what offload setup reads.
`ethtool` features: bit 56 has no name (Linux retired
`NETIF_F_HW_TLS_RECORD`); `netdev_fix_features` drops TLS TX without IP or
HW checksum offload and TLS RX without RX checksum offload.

The socket glue (TCP_ULP, `SOL_TLS`, send/receive/poll/splice) is the
userspace crate's (`userspace/specification/spec.md` §3.8).

### 3.9 Stream parser and sockmap psocks (`strparser`, `skmsg`)

`narf_net::strparser::StrParser` is Linux's `net/strparser` without the
socket: `process(data, &mut dyn StrpCallbacks) -> usize` appends stream
bytes and cuts them into messages, asking `parse_msg(head)` for the length
of the one in progress (positive: its length, 0: more bytes needed,
negative: an errno that aborts the parser) and handing each whole message
to `rcv_msg`. A length past `max_msg_size`, or one not longer than the
bytes already parsed (`EPROTO`), aborts it; `stopped()` / `error()` report
that. `pause` / `unpause` / `stop` as Linux's. LINUX-GAP: no receive
timeout (`sk_rcvtimeo` → `ETIMEDOUT`).

`narf_net::skmsg` is `sk_psock`: the state of one TCP socket held by
sockmaps (bpf §3.21), reached by the socket through `PsockSocket` and
running programs through `PsockProg`, both traits so the module knows
neither the socket layer nor the BPF runtime. `Psock::new(sock, cookie,
listener)`; `Psock::link(map, key, progs)` takes a map's programs
(`EBUSY` when the socket already runs a program of a kind they set,
`sock_map_link`; `EOPNOTSUPP` when its receive path takes no psock) and
starts the receive side once a receive verdict is set (a stream parser with
a stream verdict runs through the stream parser, a verdict alone judges each
received chunk); `unlink_from` reverses one link and frees the slots of the
receive programs it stops (`sock_map_del_link`); `release(psock)` takes it
out of every map (`PsockMap::unlink`), and leaves its backlog to its one
drainer.

- `sendmsg(psock, buf, depth)` is `tcp_bpf_sendmsg` /
  `tcp_bpf_send_verdict`: messages of at most `SK_MSG_MAX` bytes, the
  verdict mapped by `sk_psock_map_verd`, `apply_bytes` and `cork_bytes`
  accounting, pass to the socket's own egress, redirect to another
  psock's ingress (`BPF_F_INGRESS`) or egress, drop as `EACCES` with the
  application's count reduced by the dropped bytes and the program's size
  change. One sender at a time runs the verdict; a concurrent one sees
  `EAGAIN`.
- `rx_input(psock, data, depth) -> Option<usize>` takes received stream
  bytes while the receive side runs (`None` otherwise). Pass queues them
  for the socket's own reader (`PsockSocket::psock_ingress`), redirect to
  the target psock's backlog, drop discards. `rx_take(psock, data, depth)`
  is the same for bytes that already left the receive queue; a
  `Psock::rx_hold` from before they did keeps the programs for them.
  `pump(psock)`
  drains a backlog stalled behind a full destination.
- The backlog is three queues that move independently: the socket's own
  stream still to be judged (`input`), judged bytes for its reader
  (`ingress`) and judged bytes to send out of it (`egress`). A socket that
  cannot send still has its input judged, so sockets that redirect to each
  other do not block. Its own stream, what others redirect to its reader and
  what waits to be sent are bounded by `PSOCK_BACKLOG_MAX` bytes each. A
  redirect whose target is full waits at the head of its source's input and
  goes on when the target has room; input past the bound is refused, which
  closes the sender's window (Linux queues redirects without a bound). A
  released psock drops what waits for its reader or to be sent, judges the
  rest of the stream it took, and its redirects go to their targets, waiting
  for room there with the psock (Linux judges on arrival and has them in the
  target's `ingress_skb` by then).
  `Psock::rx_room` and `Psock::rx_pending` tell a socket to wait, and
  `PsockSocket::psock_rx_progress` that it may look again. Bytes are lost
  only to a target that is gone or cannot send any more, and with a psock
  whose reader did not get to them (`PsockStats::drops`).
- A send out of a socket that fails with `ENOMEM` is tried again a jiffy
  later (Linux's `-EAGAIN`). Any other error breaks the pipe as in
  `sk_psock_backlog`: what waits to be sent is dropped, the socket reports
  the error (`PsockSocket::psock_error`, `sk_psock_report_error`), and the
  psock takes neither a redirect nor a pass from then on
  (`SK_PSOCK_TX_ENABLED`).
- Redirect chains are drained at most `MAX_REDIRECT_DEPTH` psocks deep in
  one call; the rest, a long backlog and a failed allocation go on in the
  psock's work item (`sk_psock_backlog`, `schedule(psock, delay)`), which
  also puts the last reference to a socket that was closed while its backlog
  was drained. Stream messages are at most `STRP_MAX_MSG` bytes.
- A listener's psock takes no programs (`sock_map_link`, `no_progs`).

`narf_net::tcp_bpf` puts a psock on a kernel-TCP connection
(`tcp_bpf.c`): `attach(tcb, psock)` / `detach(tcb, psock)`, `set_rx(tcb,
psock, on)` when its receive programs start and stop; only the psock that is
on the connection can stop them. TCP calls
`after_segment(tcb)` once a segment is processed: with a receive verdict
the queued bytes are taken and judged in order (`sk_psock_verdict_data_ready`
/ `sk_psock_strp_data_ready`), as far as the backlog has room, so a slow
reader or redirect target closes TCP's window; the backlog is drained again
(`sk_psock_write_space`), and `rx_progress(tcb)` takes more of the stream
once it has room. `ingress(tcb, data)` queues bytes for the socket's reader
(`ingress_msg`, at most `PSOCK_BACKLOG_MAX`), which `recv(tcb, buf, peek) ->
Option<Result<usize, i32>>` returns before TCP's
(`tcp_bpf_recvmsg{,_parser}`; `None`: ask TCP), `poll_state` / `readable`
count as readable and `queue_ioctl(Inq)` reports (`tcp_bpf_ioctl`: TCP's
own queue only without a receive verdict). TCP's error and end of stream
come after the last byte that may be for this reader: while some are being
judged, or wait in the backlog or in TCP for room in it, a read is `EAGAIN`,
`poll` reports neither TCP's bytes nor its end of stream, and the reader is
notified when that is over. A connection that reaches TIME-WAIT or CLOSED or
whose socket closes is unhashed (`unhash(tcb)`, `sock_map_unhash`,
`sock_map_close`): its psock is released from every map, once it has taken
and judged all that TCP still holds.

## 4. Invariants & safety properties

- A frame buffer is owned by exactly one holder at a time — either
  the driver domain (pre-RX / post-TX completion) or the consumer
  (post-RX / pre-TX submit).
- What the stack keeps is shared memory, whichever domain called it. A
  driver enters with its own rights, and the entry opens a
  shared-allocation window until it returns (`src/crossing.rs`): queued
  frames, neighbour entries, socket and registry state never belong to
  the driver's domain. Registries of driver objects assert that the object
  they are given is shared.
- No L3+ parsing happens in the kernel. Packets are opaque bytes
  across the contract.
- `IfaceRegistry` is read-mostly; updates (interface add/remove)
  use RCU so list readers never lock.
- Admin operations cannot be performed with Rx/Tx caps alone.
- MTU changes do not leak in-flight frames of the old MTU.
- **Frame rings inherit `ipc/` §4 invariants in full:** explicit
  release/acquire barrier pair on every index transition (matters
  on aarch64), cache-line partitioned head/tail/payload, on-aarch64
  retag of every pointer crossing into the receiver's domain.
- **RX ring back-pressure: drop-newest with counter, never block the
  driver.** A NIC RX path cannot wait — the hardware will drop on
  its side anyway. When the receiver-side ring is full, the driver
  drops the frame, increments a per-ring `rx_dropped` counter
  visible in `IfaceStats`, and emits a `tracing/` event. This is
  the exception to the "no silent drops" rule: line-rate networking
  forces it.
- **TX ring back-pressure: standard `ipc/` blocking-via-waker.** The
  user-side stack daemon submits TX frames; if the ring is full it
  is woken when the driver drains, exactly as `ipc/` §4 specifies.
  No hot-path drop on TX.
- **TX submissions follow the `abi/` §3.1 cancellation protocol.**
  Dropping a TX Future requests cancel; terminal completion is one
  of `Ok` (frame left the NIC), `Cancelled` (driver reclaimed the
  descriptor before transmit), or `CancelRequested` (already in
  hardware TX queue, must wait). RX has no cancel — frames arrive
  or don't; the RX ring is purely observational.

## 5. Architecture notes

Arch-neutral at the spec level. Hardware-specific offload negotiation
happens inside `drivers/net/` per-driver.

## 6. Dependencies

- **Consumes:** `drivers/net/` (frame source), `ipc/` (rings),
  `capabilities/`, `io/` (DMA), `memory/`, `rcu/` (registry reads),
  `tracing/` (per-frame USDT, opt-in).
- **Provides to:** `userspace/` (stack daemon), `drivers/net/`
  (as the contract it implements), any kernel subsystem that needs
  raw frames (rare — mostly test tools).

## 7. Stage assignment

| Stage | Lands                                                          |
| ----- | -------------------------------------------------------------- |
| 3     | Contract types, interface registry, loopback, virtio-net attached. |
| 4     | Userspace stack-daemon protocol, Admin cap flow, hardware NIC integration via `drivers/net/`. |
| post-1.0 | XDP-equivalent fast-path filters (declarative, not VM), optional minimal in-kernel stack for boot-only networking. |

## 8. Resolved decisions

### 8.1 In-kernel stack scope (resolved)

**Decision:** **no in-kernel TCP/IP stack at v1.0**. All L3+
(IP, TCP, UDP, TLS) lives in user-mode stack daemons. The
kernel `net/` only owns:

- L2 frame ingress/egress at the device boundary.
- MAC-address binding via `Cap<NetIface, _>`.
- Optionally, a pre-mounted user-mode stack daemon image for
  boot-time PXE-style operations (loaded from initramfs).

Network-boot scenarios use the pre-mounted user-mode stack;
no kernel protocol code. This keeps NARF microkernel-pure
on the network path.

### 8.2 Interface naming (resolved)

**Decision:** **capability-only addressing internally;
operator-facing names via a thin naming service**.

Inside the kernel and stack daemons, interfaces are named
solely by their `Cap<NetIface, _>` (with bus-device-path
badge). For operator tooling, a small naming daemon
(`narf-ifnamed`) maps caps to stable names like `wan0`,
`lan0`, etc., reading a `narf.network.toml` config file.

This avoids Linux's famous network-interface naming wars
(predictable names vs. eth0 vs. systemd renaming) — the
stable names live in operator config, not in udev-equivalent
kernel-side magic.

### 8.3 Hardware hash steering / RSS (resolved)

**Decision:** **consumer declares an `RssScheme` enum**;
driver implements as best the hardware allows.

```rust
pub enum RssScheme {
    None,                          // single-queue, no steering
    HashIPv4,                      // 5-tuple hash on IPv4 traffic
    HashIPv6,                      // 5-tuple hash on IPv6
    HashAuto,                      // either, driver picks
    Custom(Cap<RssKey, Read>),    // consumer-supplied hash key
}
```

The hash key (when consumer-supplied) lives behind a cap so
the kernel doesn't see the bytes — the driver writes the key
into the device's RSS table directly via its
`Cap<BusDevice, Write>`.

Drivers without RSS hardware degrade to `RssScheme::None`
silently; consumers that needed steering observe the
single-queue throughput floor.

### 8.4 High-performance / fast-path networking (resolved)

**Decision:** **first-class polled fast-path data-plane
support** as a NARF-native mechanism. The same kernel-bypass
ideas that DPDK / VPP / Snabb / netmap pioneered, expressed
through NARF's existing primitives — caps, user-mode-domain
drivers, polled futures, huge-page DMA pools — without
inheriting any specific external API.

A fast-path NIC driver is a driver crate that:

- Declares `host = "user-mode-domain"` in its manifest, so
  it runs as a sandboxed user-mode process (not in the
  kernel). Bug or malice cannot crash the kernel.
- Holds `Cap<BusDevice, Dma>` + `Cap<MsiXTable, _>` +
  `Cap<DmaBuffer, _>` with a quota request sized for the
  packet pool (see `drivers/spec` §17.2).
- Declares `dispatch = Polled` in its registration so the
  framework does not deliver MSI-X — the driver polls RX
  descriptor rings directly via MMIO.
- Optionally pins polling threads to specific CPUs via
  `Cap<CpuAffinity, _>`.

NARF provides four primitives that make line-rate fast-path
work without kernel-side per-packet overhead:

#### 1. Huge-page DMA buffer pools

`io/spec` §8.1 exposes `alloc_coherent`; the
fast-path-friendly variant pulls from `memory/`'s folio
allocator at huge-page granularity:

```rust
pub fn alloc_pool(
    bytes:    usize,
    granule:  PageSize,        // Page4K | Huge2M | Huge1G
    dev:      &Cap<BusDevice, Dma>,
    quota:    &Cap<Quota, Spend>,
) -> Result<Cap<DmaBuffer, Read | Write>, IoError>;
```

The returned cap covers the whole pool. Sub-allocation
into fixed-size packet slots happens in the driver's
address space without further kernel calls — same model as
slab over a heap, but for DMA-pinned memory. Slot phys
addrs are stable for the pool's lifetime; the driver hands
them to the NIC's descriptor rings.

#### 2. Per-queue CPU steering

A fast-path NIC driver creates one RX/TX queue pair per
polling thread. The framework lets the driver program each
queue's hardware-redirection target independently:

```rust
pub fn bind_queue(
    table:      &Cap<MsiXTable, ProgramQueue>,
    queue_idx:  u16,
    target_cpu: CpuId,
) -> Result<(), MsiXError>;
```

For polled drivers this is largely ceremonial (no IRQs are
expected) but ensures that any hardware-driven RSS routes
flows to the queue intended for that CPU's polling thread.

#### 3. Hardware flow steering

`RssScheme` (§8.3) covers the symmetric / 5-tuple-hash
common case. For consumers that need explicit flow
direction (per-tenant routing, DDoS-mitigation rules,
segregating control vs. data flows), there's an explicit
flow-rule API:

```rust
pub struct FlowFilter {
    pub match_tuple: TupleMatch,          // 5-tuple + masks
    pub action:      FlowAction,          // Queue(u16) | Drop | Mirror(u16)
}

pub fn install_flow(
    iface: &Cap<NetIface, FlowSteer>,
    rule:  FlowFilter,
) -> Result<FlowHandle, NetError>;
```

`Cap<NetIface, FlowSteer>` is a separate cap right (not
every NIC consumer may install flows; this is a privileged
operation). Drivers translate `FlowFilter` to whatever
their hardware exposes (Intel flow-director, NVIDIA
steering tables, ARM CCP). Drivers without hardware
filtering reject with `Err(NotSupported)` and the consumer
falls back to software-side classification.

#### 4. Zero-copy data path

The fast-path data-plane runs entirely in user space:

- **TX**: the consumer writes the packet payload into a
  pool slot (in its own address space, no syscall),
  updates the NIC's TX descriptor (MMIO write through the
  driver's `Cap<BusDevice, Write>`), kicks the doorbell.
- **RX**: the consumer polls the NIC's RX descriptor ring,
  dequeues filled slots, processes them.

The kernel is touched zero times per packet in either
direction. CPU is the only bottleneck; the path is
proportional to the NIC's per-packet descriptor cost
(typically a couple of cache lines).

NARF-specific advantages over historical kernel-bypass
designs:

1. **Sandboxed**: the driver runs in user-mode-domain. A
   buggy implementation can corrupt its own state and lose
   packets but cannot crash the kernel or other tenants.
2. **Cap-typed access**: BAR maps and DMA buffers are caps;
   the driver can't forge access to memory outside its
   grant. The IOMMU is the third isolation layer.
3. **No special "bypass" framework needed** — it's the
   same Driver trait, the same SDK, the same loader. A
   driver crate flips between IRQ-driven (default) and
   polled fast-path by changing `dispatch =` in its
   manifest.

#### Reference performance

Single-flow UDP, MTU 1500, single core, contemporary
hardware (Cascade Lake / Ampere Altra):

| Mode                              | Throughput |
| --------------------------------- | ---------- |
| Polled in-kernel driver           | ~12 Mpps   |
| Polled user-mode-domain driver    | ~10 Mpps   |
| IRQ-driven kernel driver (compare)| ~2 Mpps    |

The 20% gap between in-kernel and user-mode-domain is the
cap-check cost on each MMIO doorbell — small but real.
Operators paying for the security gain accept it; operators
who want absolute peak rates can mark a driver
`host = "kernel"` and lose the sandbox (an explicit, audited
policy decision per system).

#### Naming conventions

Operators provision fast-path networking through a workspace
`narf.toml` image profile — naming convention `*-fastpath`:

```toml
[image.production-fastpath]
inherits = "production"
modules += ["narf-drivers-mlx5-fastpath"]   # vendor-supplied
```

There is no global "DPDK mode" switch — fast-path is a
per-driver capability, not a kernel-wide option. Mixed
deployments (one fast-path NIC for the data plane, one
IRQ-driven NIC for the control plane) are first-class.

### 8.5 Stack-daemon trust (resolved)

**Decision:** **out of TCB**. A bug in the user-mode stack
daemon can DoS its own connections but cannot escalate into
kernel privilege. The stack runs in `DomainId::USERSPACE_K`
with caps to specific `NetIface` instances; everything else
is unreachable.

DoS mitigation: per-stack-daemon budget caps (CPU, memory,
ring slots) limit blast radius. A malicious stack daemon
can drop its own packets but can't drop another daemon's.

### 8.5 Multi-stack arbitration (resolved)

**Decision:** **first-come single-binding per interface**.
Only one stack daemon may hold `Cap<NetIface, Bind>` per
interface at a time. Subsequent bind attempts return
`Err(InterfaceBound)`.

Operators wanting multiple stacks per interface (e.g.
"normal TCP/IP + sidecar QUIC") run a multiplexer daemon
that holds the bind and fans out to multiple sub-stacks.
The multiplexer is just another stack daemon; the
arbitration rule remains 1:1 at the kernel boundary.

## 9. ABI versioning

`net/` exports through SDK at `@v0`:

- `Cap<NetIface, _>`, `Cap<StackInstall, _>`, `Cap<RssKey, _>`.
- L2 frame submission API (driver → stack and stack →
  driver).
- `RssScheme` enum.

`NET_ABI_MAJOR = 1`, `NET_ABI_MINOR = 0`.

## 10. Open questions

(none — all v0.1 questions resolved in §8)

## 11. L4 codecs (`pkt_udp`, `pkt_tcp`, `pkt_ipv6`, `pkt_dns`)

The `net/` crate ships clean-room codecs for the wire-format layers
above Ethernet/ARP/IPv4/ICMP that `pkt.rs` already covered.
References (public-only, all IETF documents):

### UDP (`pkt_udp`)
- **RFC 768** — User Datagram Protocol (J. Postel, Aug 1980).
- **RFC 1071** — Computing the Internet Checksum (mechanism reused
  for the UDP pseudo-header sum).
- Surfaced: `UdpHeader::encode/decode`, `ipv4_pseudo_checksum`,
  `build_ipv4`, `verify_ipv4` (with the RFC 768 "0 = disabled,
  computed-0 → 0xFFFF" rule).

### TCP (`pkt_tcp`)
- **RFC 9293** — Transmission Control Protocol (W. Eddy, Aug 2022).
  §3.1 Header Format. §3.2 Control flags FIN/SYN/RST/PSH/ACK/URG/
  ECE/CWR.
- **RFC 7323** — TCP Extensions for High Performance — Window Scale
  (kind 3) + Timestamps (kind 8).
- **RFC 2018** — TCP Selective Acknowledgement Options (kind 4
  SACK Permitted, kind 5 SACK).
- Surfaced: `TcpHeader::encode/decode`, `iter_options` returning
  `TcpOption::{Mss, WindowScale, SackPermitted, Timestamps,
  Other}`, `ipv4_pseudo_checksum` + `verify_ipv4`, `build_syn` /
  `build_rst` builders. Flag-bit constants `FLAG_FIN..FLAG_CWR`.

### IPv6 + ICMPv6 ND (`pkt_ipv6`)
- **RFC 8200** — IPv6 base specification. §3 fixed header, §8.1
  pseudo-header for upper-layer checksums.
- **RFC 4443** — ICMPv6. §2.1 message general format, §3 error
  messages, §4 echo request/reply.
- **RFC 4861** — Neighbor Discovery for IPv6. §4.1–4.5 message
  layouts (Router Solicitation / Advertisement, Neighbor
  Solicitation / Advertisement, Redirect). §4.6 option formats
  (Source / Target Link-Layer Address, Prefix Information, MTU).
- Surfaced: `Ipv6Header::encode/decode`, `pseudo_checksum`,
  `Icmpv6Header`, ND option iterator + appender, message builders
  for RS / NS / NA (with R/S/O flags) / RA (with M/O flags +
  CurHopLimit + Router Lifetime + Reachable / Retrans timers).
- `ipv6_stack::build_udp_segment` constructs the mandatory non-zero IPv6 UDP
  checksum. `ipv6_stack::send_udp` performs IPv6 longest-prefix route lookup,
  preferred/deprecated source selection, gateway-aware NDP lookup or RFC 2464
  multicast MAC mapping, and emits the complete Ethernet frame. RX validates
  the IPv6 pseudo-header checksum and UDP length before forwarding the exact
  payload and ingress ifindex through the registered userspace datagram hook.
  A unicast cache miss installs an `Incomplete` NDP entry and emits a Neighbor
  Solicitation to the target's solicited-node multicast address with IPv6 hop
  limit 255; repeated sends do not flood duplicate solicitations while that
  resolution is pending. The complete UDP segment is retained on that
  neighbour's queue and emitted when the Neighbor Advertisement updates the
  cache. A queue holds `net.ipv6.neigh.<dev>.unres_qlen_bytes`, and the oldest packet
  is dropped first and not reported to the sender; at most `gc_thresh3` neighbours of a
  namespace have one, and a packet for one more is dropped. TCP
  segments and forwarded packets wait there too (`neigh_output6`). When the
  last solicitation has gone unanswered for `retrans_time_ms` the packets are dropped
  (`ndisc_error_report`): a UDP socket hears of an unreachable address
  (`EHOSTUNREACH`, a soft error), `connect(2)` fails with `EHOSTUNREACH`, the
  raw ICMPv6 sockets read a Destination Unreachable code 3 about an ICMPv6
  message, and the sender of a forwarded packet gets one. The packets of a
  neighbour that makes room for another are freed without a word
  (`neigh_destroy`). An error to a sender without a route is not sent, and counts in
  `Ip6OutNoRoutes` (`icmp6_send`). `connect6_start_in` to an address of this host is
  `ECONNREFUSED`: its caller has looked for a listener there.
- ICMPv6 errors that quote a UDP datagram reach the AF_INET6 socket that sent
  it (`install_udp6_error_hook`, `__udp6_lib_err`) with the errno of
  `icmpv6_err_convert`: queued for `MSG_ERRQUEUE` under `IPV6_RECVERR`, with
  what it quotes of the datagram's payload, else reported to a connected socket
  if the error is a hard one.
- `icmp_err::install` takes the hooks for raw and ping sockets, one for each version of
  IP. They get every ICMP and ICMPv6 error of the namespace that quotes eight bytes
  behind the IP headers (`icmp_err::Quoted`, `icmp_socket_deliver`, `icmpv6_notify`), but
  no "fragment reassembly time exceeded" and no unreachable code above 15 over IPv4.
  `icmp_err::ErrorRx` is how the error arrived; the errors for UDP sockets have it too.
- `ipv6::icmp6_sock::open_in(ns, echo_id)` opens a raw ICMPv6 socket in a
  namespace and `set_net_ns(id, ns)` moves it; `deliver`, `on_rx` and `on_rx_on` take the
  namespace a message arrived in and deliver to that namespace's sockets
  only, by what `set_place` says that they are bound and connected to
  (`raw_v6_match`). They see Echo Requests too, which the kernel answers with the
  traffic class of the request.
  Such a socket sees every ICMPv6 message for its host whose checksum is right,
  those of neighbour discovery and those that the host does not take included
  (`raw6_local_deliver`). `set_room` gives it the receive buffer of its socket: once that is
  full, what comes is dropped and counted, as is a message with a wrong checksum
  (`queued_and_drops`).
- `ipv6::echo` gives Echo Replies to ping sockets (`ping_rcv`), and `Within` takes an
  ICMPv6 message to an address of this host, or the copy of one to a group, through the
  netfilter hooks to the raw and ping sockets, and answers an Echo Request.
  `Within::packet` is that packet for the transmit timestamps of its sender. A message
  that leaves has its `SO_TIMESTAMPING` request with it (`send_icmp6_headers_in`), also
  while it waits for the neighbour, and the first of its fragments is stamped.
- `ipv6_stack::send_icmp6_in` is the ICMPv6 transmit entry point
  (`#1536`): it resolves the link-layer destination (RFC 2464 §7
  multicast mapping for ff00::/8, neighbor-cache lookup of the first hop
  otherwise), sends a message above the path MTU in fragments (with
  `IPV6_DONTFRAG` or a DF-preserving `IPV6_MTU_DISCOVER` a raw socket gets
  `EMSGSIZE`; `Icmp6TxOpts::device_mtu`: from `IPV6_PMTUDISC_PROBE` on the device's
  MTU counts and not the path's, `frag_size`: `IPV6_MTU`),
  stamps the RFC 4443 §2.3 pseudo-header checksum, and emits the
  Ethernet + IPv6 frame through the interface's device path. A unicast
  cache miss queues the complete message on the neighbour's queue (the one
  its UDP segments wait in) and solicits the neighbor; `neighbor_resolved` flushes it when the NA
  arrives. Typed wrappers: `send_echo_request_in` (RFC 4443 §4.1),
  `send_ns_in` (RFC 4861 §7.2.2), `send_unsolicited_na[_in]` — one
  unsolicited NA per Preferred/Deprecated address to ff02::1, Solicited
  clear, Override set, hop limit 255 (RFC 4861 §7.2.6; the
  `netdev_notify_peers` analog the virtio-net announce path calls
  alongside gratuitous ARP) — and `send_icmp6_error_in` for the RFC
  4443 §3 errors (Destination Unreachable codes 0–6, Packet Too Big
  with the next-hop MTU, Time Exceeded codes 0–1, Parameter Problem
  codes 0–2 with Pointer), quoting the invoking packet truncated to
  the §2.4(c) bound (1232 bytes) and applying the §2.4(e) suppression
  rules (no error for an ICMPv6 error, a Redirect, a multicast-destined
  packet except Packet Too Big / Parameter Problem code 2, or a
  non-identifying source), then the §2.4(f) limits: that of the network
  namespace, which ICMPv4 has with it (`icmp_limit`,
  `net.ipv4.icmp_msgs_per_sec`, `icmp_msgs_burst`), and that of the
  destination (`net.ipv6.icmp.ratelimit`); an error above either
  returns `Icmp6SendError::RateLimited` and is counted
  (`OutRateLimitGlobal` of `/proc/net/snmp`, `Icmp6OutRateLimitHost`).
  ICMPv4 errors and echo replies have the same limits by
  `net.ipv4.icmp_ratemask` and `icmp_ratelimit`, and with
  `icmp_errors_extension_mask` an error names the device that the packet
  came in on (RFC 5837). Extended echo requests (RFC 8335) of both families are
  answered while `net.ipv4.icmp_echo_enable_probe` is on (`icmp_probe`), and
  requests for the time by ICMPv4 as echo requests are (`icmp_reply`). Which of these a
  network namespace answers, its own `icmp_echo_ignore_all` and
  `icmp_echo_ignore_broadcasts` say; what else is sent to many hosts at once is
  an error. Without `icmp_ignore_bogus_error_responses`, an error about a packet to all
  hosts of a subnet is logged and reaches no socket. `icmp_mib` counts the messages of a
  namespace, by their type too, for the lines `Icmp` and `IcmpMsg` of
  `/proc/net/snmp`.
  With `fwmark_reflect` of its family an error or echo reply is routed by the
  mark that the hooks left the packet with, and so is a TCP segment that no connection
  sends: a reset for a segment of none, and what answers for one that is over
  (`Way::of_answer`). RX answers Echo Requests
  (RFC 4443 §2.2 source rules) and solicited NS→NA replies (RFC 4861
  §7.2.4, including the DAD-probe multicast reply) through the same
  surface; `ndp::on_ns` returns the reply body plus its IPv6
  source/destination and the solicitor's link-layer address, and
  builds the NA with the interface's real MAC in the Target LL Address
  option.
- Native TCP6 RX validates the IPv6 pseudo-header checksum before entering the
  shared TCP state machine. Active and passive opens use IPv6 FIB/source
  selection and NDP, emit Ethernet+IPv6+TCP frames, and retain native IPv6
  endpoints for `getsockname`, `getpeername`, and accept.
- AF_INET6 sockets implement `IPV6_UNICAST_HOPS`, `IPV6_MTU_DISCOVER`,
  `IPV6_MTU`, `IPV6_RECVERR`, `IPV6_RECVPKTINFO`, `IPV6_RECVHOPLIMIT`,
  `IPV6_RECVTCLASS`,
  `IPV6_DONTFRAG`, and `IPV6_V6ONLY` with Linux argument validation and
  `ENOTCONN` for an unconnected `IPV6_MTU` query. UDP6 receive records retain
  destination address, ingress ifindex, received hop limit, and traffic class
  per datagram; `recvmsg` emits `IPV6_PKTINFO`, `IPV6_HOPLIMIT`, and
  `IPV6_TCLASS` control messages when the corresponding receive options are
  enabled. Control records use Linux `put_cmsg` truncation: a record prefix is
  copied when its header fits, `msg_controllen` reports consumed bytes, and
  `MSG_CTRUNC` reports omitted data.
- `ipv6::tx_headers::TxHeaders` is what a send adds to the IPv6 header: the flow
  label and the extension headers (`struct ipv6_txoptions`), each whole.
  `send_udp_tstamped` and `send_icmp6_headers_in` write them in the order of
  RFC 8200 §4.1. Hop-by-hop options, the destination options for the nodes of a
  routing header and that header are in every fragment, those for the destination
  in the payload that is cut (`ipv6_push_nfrag_opts`, `ipv6_push_frag_opts`); all
  count for the MTU. With a routing header the packet is routed to the node that it
  names (`fl6_update_dst`), and the checksum is for the final destination.
  Netfilter sees the packet with its headers, before it is cut.
- `rx_headers::RxHeaders` is what a received packet has beside its addresses, traffic
  class and hop limit: the flow label, the extension headers and the size of the longest
  fragment. While the protocol handlers run for a packet, `rx_headers::current` gives
  them (`RxHeadersScope`); UDP, raw and ping sockets keep them with a message, and
  `recvmsg` shows them as `IPV6_FLOWINFO`, `IPV6_HOPOPTS`, `IPV6_DSTOPTS`, `IPV6_RTHDR`
  and `IPV6_RECVFRAGSIZE`, or as the `IPV6_2292*` messages, to a socket that asked for
  them (`ip6_datagram_recv_specific_ctl`). What stays within the host has those that its
  sender gave.
  Of an IPv4 packet it is the size of the longest fragment, which `IP_RECVFRAGSIZE`
  shows (`ip_cmsg_recv_fragsize`).
- A Fragment header may be behind hop-by-hop options, destination options and a routing
  header. The whole packet has those of the first fragment (`ip6_frag_reasm`), and what
  was cut may begin with destination options.
- `ip_options::IpOptions` is `struct ip_options` for IPv4: `compile` checks what a
  socket gave, and the frame builders of UDP, ping and raw sockets put it behind the
  header with the address of this host, the time and the last destination in their
  places (`ip_options_build`). With a source route `dst` is the first node.
- Neighbour discovery is taken only with hop limit 255 and unfragmented
  (RFC 4861 §7.1, RFC 6980). A Neighbor Advertisement updates an entry of the
  neighbour table and creates none; it replaces a known address only with the
  Override flag (`__neigh_update`). An entry is created when a packet needs the
  neighbour, or by a Neighbor Solicitation for one of our addresses, a Router
  Advertisement or an accepted Redirect that carries the sender's or target's
  link-layer address. How it goes on is what `net.ipv6.neigh.<dev>` of the device says
  (`narf_lib::sysctl::neigh6`, `neigh_sysctl_template`), whose files start with those of
  `neigh.default`, and of which an advertisement sets the times: programs are asked for a
  neighbour `app_solicit` (0) times (RTM_GETNEIGH), then the link `mcast_solicit` (3)
  times, `retrans_time_ms` (1000) apart, and it is `NUD_FAILED` without an answer; an
  address not
  confirmed for a random time between half and one and a half of
  `base_reachable_time_ms` (30 s), drawn anew every five minutes, is asked for again
  `delay_first_probe_time` (5 s) after its next use. One work, due at the earliest of
  their deadlines, asks again, gives up, ends address lifetimes and frees
  incomplete reassemblies. A namespace has at most
  `net.ipv6.neigh.default.gc_thresh3` (1024) neighbours beside those that somebody entered to
  stay. At the limit, those go that failed or are stale for five seconds
  (`neigh_forced_gc`), and if there is none, the new one is refused (`neigh_alloc`): the
  packet for it is dropped, and `RTM_NEWNEIGH` gets `ENOBUFS`. At the end of its reachable
  time a neighbour of either family is stale, or, if it was used in the last
  `delay_first_probe_time`, asked after that time (`neigh_timer_handler`,
  `arp_cache::timer_pass`, `ndp::timer_pass`): the same work sees to it. Whoever knows that
  a neighbour is there says so (`arp_cache::confirm`, `ndp::neigh_confirm`, `neigh_confirm`):
  a TCP connection with the segment after an ACK that made progress (`tcp::neigh`,
  `sk_dst_confirm`), a program with `MSG_CONFIRM`, and over IPv6 a redirect of a router and a
  Packet Too Big. Its reachable time then begins anew, and if it is to be asked soon, it is
  reachable again instead. Each segment of a connection uses the neighbour, looking at the
  table once in a jiffy at most, and goes to the address that it has now. Messages say how
  often a neighbour was asked (NDA_PROBES), and since when it was not confirmed, used and
  changed (NDA_CACHEINFO, `neigh_event::Usage`). Listeners to
  `RTNLGRP_NEIGH` hear of each change of a state or an address that the kernel makes itself,
  but not of a neighbour that begins to be asked for or is delayed, and of each neighbour that
  it takes away (`netlink_route::neigh_event`, `__neigh_notify`). With `gc_thresh1` (128) or
  more, idle ones that are no default router leave after `gc_stale_time` (60 s), and
  failed ones at the next collection, which comes at once above `gc_thresh2` (512).
- `arp_cache` keeps to `net.ipv4.neigh.*` (`narf_lib::sysctl::neigh4`) in the same way:
  each network namespace has its `default` and `gc_*`, which start with those of the initial
  one where `net.core.neigh_inherit_init_net` (1) says so and else with Linux's
  (`neigh_table_register`), and each device its own values. Three requests go to the link
  (`mcast_solicit`), `retrans_time_ms` apart; a known address is asked `ucast_solicit` times
  and then the link `mcast_resolicit` times; `app_solicit` questions go to programs. Two
  answers of different hosts within `locktime` (1 s) leave the first.
- A route of the main table goes with the address that is its preferred source, once no
  device of the namespace has that, and RTM_DELROUTE tells of it (`route::source_gone`,
  `fib_sync_down_addr`).
- `route::redirect`: a learned gateway lasts `net.ipv4.route.gc_timeout` (300 s) or until
  `net.ipv4.route.flush` is written; this host sends `redirect_number` redirects to another
  one, `redirect_load` apart and each time twice as far, and again after
  `redirect_silence` (`narf_lib::sysctl::route4`, files of the initial namespace but for
  `flush`, `min_pmtu`, `mtu_expires` and `min_adv_mss`). The sender of packets without a
  route hears of that `error_burst / error_cost` times at once and then once for each
  `error_cost` (`icmp_limit::may_hear_of_no_route`, `ip_error`). A redirect may be about a packet of a raw socket of any protocol.
- `arp_pneigh` has the addresses that this host answers ARP requests for although they are
  another host's (NTF_PROXY entries, of a device or of all): on a device that forwards, if
  packets for the address leave by another one, with the delay of `proxy_arp`.
- Every link message has the limits of the device (`netlink_route::link_limits`: MTU 68 to
  65535, GSO, GRO and TSO, queues), its promiscuity and allmulti counts and how often its
  carrier changed, up and down. With a driver that knows the permanent address
  (`NicControl::permanent_mac`) it has IFLA_PERM_ADDRESS.
- `netlink_route::neightbl` shows both tables (RTM_GETNEIGHTBL, `ip ntable`), with
  `struct ndt_config` (a table is a list, so that what is said of a hash is 0) and
  `struct ndt_stats`, and changes them (RTM_SETNEIGHTBL): the values of a device, or of
  `default`, which the devices do not follow then. `/proc/net/stat/arp_cache` and
  `ndisc_cache` show the same counts (`neightbl::proc_stat`).
- `ipv6::pneigh` has the addresses that this host answers solicitations for although
  they are another node's (NTF_PROXY entries of RTM_NEWNEIGH, of a device or of all):
  where `net.ipv6.conf.{all,<dev>}.proxy_ndp` is on and the device forwards, at once for
  a solicitation to this host, else after a random part of `proxy_delay`, with at most
  `proxy_qlen` that wait. RTM_GETNEIGH with NTF_PROXY dumps them.
- `ipv6::forward` is `ip6_forward`: it looks up the route of a packet that is for
  another host, or that a source route sends on, asks the inbound policies of IPsec,
  takes one hop, hands neighbour discovery for a proxied address to this host, tells the
  sender of a better router on its link (Redirect, limited for each destination) and
  what stops the packet, and shows it to the netfilter hooks and to IPsec.
- `ipv6::exthdrs` follows the extension headers of a packet that comes in
  (`ip6_protocol_deliver_rcu`): hop-by-hop options before anything else, destination
  options, Fragment and routing headers, in any order, until a protocol that is no
  header; one that nobody knows is answered with Parameter Problem code 1. Options that
  are not known are skipped, dropped or answered as their number says, and
  `net.ipv6.max_{hbh,dst}_opts_number`, `max_hbh_length` and `max_dst_opts_length` bound
  them. A fragment that ends past the longest packet or not at a multiple of 8, a first
  one that ends before the header of the protocol above, and one within a packet that was
  put together of fragments are dropped, and their sender is told (code 0 or 3). A routing
  header is followed for the types that the device is told to take, by
  the smaller of `conf.all` and its own value, and none is type 0 (RFC 5095):
  - type 2, unless `accept_source_route` is below 0, and the Home Address option, both
    for mobile nodes that IPsec has a state for (`xfrm::mobility`, RFC 6275);
  - type 3 where `rpl_seg_enabled` is on (`ipv6::rpl`, RFC 6554);
  - type 4 where `seg6_enabled` is on (`ipv6::seg6`, RFC 8754). `seg6_require_hmac` 1
    takes signed headers alone, 0 looks at a signature that is there, and -1 at none.
    The generic netlink family `SEG6` sets and lists the keys of signatures.
- `ipv6::ioam6` fills in the hop-by-hop option of in-situ telemetry (RFC 9197, RFC 9486)
  of a packet that came in on a device with `ioam6_enabled`, if its IOAM namespace is
  one that the generic netlink family `IOAM6` has added: `net.ipv6.ioam6_id` and the
  `ioam6_id` of the devices, the time, the queue, the data of the namespace and its
  schema. The group `ioam6_events` hears of each trace.
- `ipv6::flowlabel::make` gives a packet without a flow label one of its flow, as
  `net.ipv6.auto_flowlabels` and `IPV6_AUTOFLOWLABEL` say (`ip6_make_flowlabel`), but
  none to neighbour discovery and to what a tunnel sends (a vxlan device may name one).
  For a TCP segment
  (`tcp::flow_label`) the transmit hash of its connection counts in place of the
  addresses and ports. `net.ipv6.flowlabel_reflect` gives connections (1), resets (2)
  and echo replies (4) that of the packet they answer. With `IPV6_FLOWINFO_SEND` a
  socket names it in the address of a send or a connection (`fl6_sock_lookup`): one of its
  own, or any (else EINVAL) while nobody in the namespace has one that is not for all.
  `IPV6_FLOWLABEL_MGR` has a socket
  hold labels alone or with a process, a user or all (`flowlabel::Held`), for as long as
  it is open and for their linger time after that; `/proc/net/ip6_flowlabel` lists them.
  A label may go with the extension headers that the control messages behind its request
  give, but none for the destination alone: a send with the label has those, and of its own
  only the ones for the destination (`Held::merge`, `fl6_merge_options`). Others may not use
  such a label, nor any that they do not have while there is one.
  Without CAP_NET_ADMIN over the host a socket holds 32, one that it has asked for twice
  counting twice, and a network namespace gets no new one once it has 3072 (`ENOBUFS`).
- `ndp::on_redirect(iface, src_ip, body)` takes a Redirect only from the
  current first hop of its destination, to another router on the link or to the
  destination itself, while the interface does not forward and
  `net.ipv6.conf.<dev>.accept_redirects` is not 0. A first hop is the gateway
  of any route to the destination, or where that gateway redirected it before
  (`__ip6_route_redirect`). It is kept beside the FIB,
  for at most 5120 destinations per namespace, and holds for the packets of
  that gateway's route until the route is removed or no packet has used it for
  60 s.
- Routes from Router Advertisements stand beside configured ones; a
  configured route to the same prefix and interface replaces them until the
  next advertisement. An interface keeps `net.ipv6.conf.<dev>.max_addresses`
  default routers, as many on-link prefixes and as many prefixes behind routers (never less than
  `route::MAX_LEARNED` = 16; 0 is no limit), each until its lifetime ends;
  lifetime 0 removes it, and so does a Neighbor Advertisement of the router
  without the Router flag (`route::clean_tohost_in`).
- Among routes of the same prefix length `route::lookup_in` takes the lowest
  metric, then the highest router preference (RFC 4191), then the one entered
  first (`find_rr_leaf`); an expired route does not count. On a host, a route
  whose router did not answer three solicitations (`route::neighbours_failed`)
  is used only while no other route covers the destination, not even a less
  specific one; the router is asked again at most every `router_probe_interval` seconds
  (60, `rt6_probe`).
- The prefixes of an advertisement are taken one after another (`ipv6::ra::take`): the
  route, the address and its temporary ones, then RTM_NEWPREFIX, which is not sent where
  the device could not have an address (not 64 bits, no identifier, `max_addresses`). An
  advertisement that prolongs a preferred address lets its newest temporary address have
  a successor again.
- A namespace that becomes a router (`net.ipv6.conf.{all,<dev>}.forwarding`) forgets what
  routers have advertised, their prefixes too, except for a device where `accept_ra` is 2
  (`rt6_purge_dflt_routers`). `conf.all.force_forwarding` is for the devices that are
  there, not for new ones, and ends with `conf.all.forwarding`; a netconf message about it
  has the number of the device alone.
- `net.ipv6.*`, `net.ipv6.route.*` and `net.ipv6.icmp.*` have a value for each network
  namespace (`narf_lib::sysctl::ipv6_net`), which starts with Linux's. `ipv6::icmp_limit`
  has `icmp.ratelimit` and `ratemask` for each destination beside the bucket of the node,
  which is asked first and gives a token only for a message that its destination may have,
  and the requests that `icmp.echo_ignore_*` leave unanswered. With
  `icmp.errors_extension_mask` 1, `ipv6::icmp_ext` has Destination Unreachable and Time
  Exceeded messages say which device the packet came in on (RFC 5837); `ipv6::dst_gc` goes by
  `route.gc_*`.
- The settings of a device are `narf_lib::sysctl::ipv6`'s (`Key`, with the
  numbers of DEVCONF_*), for `all`, `default` and each device of each network
  namespace; a write goes through `ipv6::conf::write`, which does what belongs to
  it. `disable_ipv6` takes the addresses and routes of the device away, which then
  takes no IPv6 packet, sends none and refuses an address, and a route out of it, with
  EACCES (`lo` too), and sets it up again. A device whose MTU is below 1280 has no IPv6: its addresses,
  settings and counters go with their files, it is in no dump of links or settings of
  AF_INET6, and it starts as a new one when the MTU is large enough. `forwarding` for all is
  written to every device, makes routers of them (the Router flag, the groups ff02::2,
  ff01::2 and ff05::2, no default route of others) and is told to
  `RTNLGRP_IPV6_NETCONF`; RTM_GETNETCONF answers for `all`, `default` or a device,
  and a dump goes over the devices to those for `all` and `default`.
- A device that comes up with carrier makes a link-local address as `addr_gen_mode`
  says: 0 from its MAC, 1 none, 2 and 3 the identifier of RFC 7217 from
  `stable_secret` or a random secret, with `net.ipv6.idgen_retries` more where other
  nodes have it. IFLA_AF_SPEC of a link message has the flags, settings, counters,
  token and mode of AF_INET6 and sets the last two. With its first link-local address
  in use a device asks for routers (`router_solicitations`, `_interval`,
  `_max_interval`, RFC 7559) until one answers.
- An advertisement (`ipv6::ra`) gives a device whose `accept_ra` is 2, or 1 while it
  is no router, what the `accept_ra_*` let it: a default route with
  `ra_defrtr_metric`, the hop limit, the MTU of IPv6, the times of neighbours, on-link
  prefixes and addresses. RTNLGRP_IPV6_IFINFO, _PREFIX and _ROUTE tell of them. One with an
  option that does not end within it is dropped (`ndisc_parse_options`).
- A Route Information option (RFC 4191 §2.3, `ipv6::ra::route_info`, `rt6_route_rcv`) makes
  a route to its prefix through the router, with metric 1024 and its preference, changes
  the preference and the end of one that is there, and with lifetime 0 ends it; without a
  prefix it is a default route. `accept_ra_rtr_pref` must be on, the length of the prefix be
  within `accept_ra_rt_info_min_plen` and `_max_plen` (0 at first: no such route), and
  the lifetime be `accept_ra_min_lft` at least.
- RTNLGRP_ND_USEROPT hears of the options that are for programs (RTM_NEWNDUSEROPT,
  `netlink_route::nduseropt`): prefixes, name servers and search lists, 6CO, the captive
  portal and PREF64, each as it was, with the device and the router.
- SLAAC stops at `net.ipv6.conf.<dev>.max_addresses` addresses
  (16) and refreshes the lifetimes of those it has
  (RFC 4862 §5.5.3 e, `ra_honor_pio_life`). An address with
  `IFA_F_MANAGETEMPADDR`, as each of those has, comes with a temporary one
  (`ipv6::tempaddr`) while `use_tempaddr` is above 0, for `temp_valid_lft` and
  `temp_prefered_lft` at most, and with the next one before that is deprecated. A new
  address is tentative until its duplicate
  address detection ends (`addrs::dad_pass`, RFC 4862 §5.4):
  `net.ipv6.conf.<dev>.dad_transmits` (1) probes after a random part of
  `router_solicitation_delay`, a RETRANS_TIME apart, with a nonce (RFC 7527) unless
  `enhanced_dad` is off, and as long for an answer. A tentative
  address is neither a source nor local (`is_local_in`), unless it is optimistic
  (RFC 4429, `optimistic_dad`). Another node's
  probe or advertisement for an address with a lifetime removes it; another
  random one replaces a temporary one, and
  after `regen_max_retry` taken ones the device gives up temporary addresses
  (`use_tempaddr` -1). An address configured by
  hand (`addrs::configure_in`) is checked in the same way once the link is
  ready; a duplicate without an end stays, unused, as
  `IFA_F_TENTATIVE | IFA_F_DADFAILED`. A configured address takes the lifetimes
  it is given, and its prefix gets an on-link route (metric 256 or
  IFA_RT_PRIORITY, `RTPROT_KERNEL`) that ends with the last address that needs
  it (`check_cleanup_prefix_route`), and RTM_NEWROUTE and RTM_DELROUTE tell of it, also
  when a route ends (`fib6_age`);
  there is none with `IFA_F_NOPREFIXROUTE`. It stands beside routes with another metric,
  and a route that has no end gets none from an address that has one.
- RTM_NEWADDR, RTM_DELADDR and RTM_GETADDR for AF_INET6 are `netlink_route::addr6`'s, with
  the checks, texts and errnos of `inet6_rtm_newaddr`, `inet6_rtm_deladdr` and
  `inet6_rtm_getaddr` in their order; RTM_GETADDR without NLM_F_DUMP asks for one address,
  and for IPv6 only. Beside another IFA_LOCAL, IFA_ADDRESS is the peer of the address: a
  route to it (/128) comes when the address is in use and goes with it, a change to
  another peer or metric moves the routes (`inet6_addr_modify`), and messages have both.
  A multicast address needs `IFA_F_MCAUTOJOIN`, with which the device is in the group
  while it has the address. `ipv6::addrs` tells of every address from its own state:
  tentative when it is new, when it comes into use, when it changes and when it goes,
  before its routes.
- `::1` of `lo` can be taken away, or changed, as any other address
  (`ipv6::addrs::loopback`), and is there again when `lo` is set up; both are told of.
  There is no detection with `IFA_F_NODAD`, on a device without neighbours, or
  where `accept_dad` is below 1 for the device and for `all`; with 2 a duplicate of
  the link-local address of the MAC disables IPv6 on the device. The
  end of a detection, an autoconfigured address that needs none, and the deprecation
  and the end of an address are
  announced to `RTNLGRP_IPV6_IFADDR`. Expired routes leave within 30 s
  (`ip6_rt_gc_interval`).
- A device that is set down loses its IPv6 routes, neighbours, routers and
  addresses (`addrs::device_down`, `addrconf_ifdown`), which RTM_DELROUTE and
  RTM_DELADDR announce. One of several next hops out of it stays, marked
  RTNH_F_DEAD, while another one's device is up, and takes no flow until its own
  is. Where `net.ipv6.conf.{all,<dev>}.keep_addr_on_down` is above 0 (the one for
  all decides unless it is 0), the addresses without an end stay, but for
  link-local ones, and are tentative. When the device is up (`addrs::device_up`)
  the prefixes of these are on the link again, their duplicate address detection
  starts anew unless they came with `IFA_F_NODAD`, and a link-local address that
  went is made again as `addr_gen_mode` says. With `ndisc_notify` the link is told of
  its addresses then, and when it has another MAC, which its neighbours are forgotten
  with, as they are without carrier (`ndisc_evict_nocarrier`). A request
  that gives an address to a device that is down makes no route. The routes out of
  a device without carrier are shown with RTNH_F_LINKDOWN, and go unused only where
  `net.ipv6.conf.<dev>.ignore_routes_with_linkdown` is set; a write to that for all
  reaches every device (`addrconf_fixup_linkdown`).
- `addrs::source_for(ns, dev, dst)` is `ipv6_dev_get_saddr`: of the addresses of all
  devices, or of `dev` alone for a neighbour or a group, the first by the rules of
  RFC 6724 §5 (`pick_source_in` looks at `dev` alone always), and `::1` where none
  reaches as far as the destination. The labels are those of
  the namespace's table, and `use_tempaddr` and `use_optimistic` those of the
  device that has the address. The preferences of a socket
  (`IPV6_ADDR_PREFERENCES`, RFC 5014) go into `addrs::source_preferring` and come
  before `use_tempaddr`, in the choice at connect(2) and for each datagram, and in that of
  a route whose addresses decide (`Flow6::prefs`).
- The addresses of a namespace are kept, listed and compared in the order of
  `ipv6_link_dev_addr`: by device, those with a larger scope first, and of one scope the
  newest first.
- The address labels of a namespace (`netlink_route::addrlabel`) are changed by
  RTM_NEWADDRLABEL and RTM_DELADDRLABEL and shown by RTM_GETADDRLABEL, for one address
  or in a dump in Linux's order. `ifal_index` names the one device whose addresses an
  entry is for; it comes before that for every device with a prefix of the same length,
  and stays when the device goes. Each entry is charged to the memory cgroup of whoever
  adds it (ENOMEM); there is no other limit.
- `ipv6::mib` counts the packets and messages of each device and namespace
  (`IPSTATS_MIB_*`, `ICMP6_MIB_*`, `UDP_MIB_*`) while it is registered, a datagram as
  received when a program has read it, and `mib::render` is `/proc/net/snmp6` and
  `/proc/net/dev_snmp6/<dev>`. Packets from this host to itself, which the socket layer
  hands over without frames on `lo`, count as if they had been sent (`mib::within_host`):
  they arrive on `lo`, and leave and are delivered at the device of the address. Of a
  TCP connection these are its handshake and its data. A datagram without a route, or
  that a device has no room for, is counted as that and not as sent. The messages that a destination has had enough of count
  for the namespace alone. Link messages have the counters of the device in the order of
  `IPSTATS_MIB_*` and `ICMP6_MIB_*`, and no statistics at all if IFLA_EXT_MASK has
  `RTEXT_FILTER_SKIP_STATS`.
- `ipv6::mcast` keeps the multicast groups of each device: those that it joins by
  itself (all nodes, all routers while it forwards, the solicited-node group of each
  address) and those of sockets, with the sources that all of them together want to
  hear (INCLUDE or EXCLUDE, `ip6_mc_add_src`, `ip6_mc_del_src`). The hardware filter of
  the device follows while it is up. The groups outlast its being down, and end with it
  or with a MTU below 1280. An address with `IFA_F_MCAUTOJOIN` is a group that the
  device is in as long as it has it (`mcast::add_address`); without that a group is no
  address, EADDRNOTAVAIL. A packet for a group that the device is not in goes no
  further, and one from a source that nobody in it wants counts as `Ip6InDiscards`.
- Multicast Listener Discovery (RFC 2710, RFC 3810) tells the link of them: what is
  joined, left or filtered in another way is reported as often as the robustness says,
  at random times within `mldv{1,2}_unsolicited_report_interval`, and all of it with the
  first link-local address in use, when the device is up or has carrier again, with each
  address that is configured by hand and on `NETDEV_RESEND_IGMP`. Reports come from the
  link-local address, or `::` without one, with a hop limit of 1 and the Router Alert
  option, and are no longer than the MTU. ff02::1 and what is of the interface alone is
  never reported. Queries count that a router on the link sent so; at most 32 wait for
  each device, of which a pass looks at 8. The robustness and the intervals are those of
  the querier, or `net.ipv6.mld_qrv` (2). After a query of version 1 the device speaks
  that version until the router has been silent for long enough, unless
  `force_mld_version` (that of `conf.all` first) says which one.
- `ipv6::anycast` has the addresses that a device shares with other hosts: the one of
  each of its subnets while it forwards (RFC 4291 §2.6.1, none for a prefix of 127
  bits), and those that sockets ask for. Packets for them are taken, but the choice of a
  source never falls on one: an echo is answered from another address of the host, or not
  at all (`icmp.anycast_src_echo_reply`, `icmp.echo_ignore_anycast`), and no TCP connection
  is made to one. No error goes to one unless `icmp.error_anycast_as_unicast` is set. A
  solicitation that a group got is answered like one for a proxy neighbour, after up to
  `proxy_delay` and without the Override flag (RFC 4861 §7.2.7); `proxy_qlen` answers wait
  for each device.
- RTM_GETMULTICAST and RTM_GETANYCAST dump both, and `RTNLGRP_IPV6_MCADDR` and
  `RTNLGRP_IPV6_ACADDR` hear of each that comes or goes
  (`netlink_route::addr_groups`).
- `igmp` keeps the IPv4 groups of each device in the same way
  (`ipv6::mcast::filter` for both): 224.0.0.1 while it is up, and those of sockets with
  the sources that all of them together want to hear. A packet for a group that the
  device is not in, or from a source that nobody in it wants, goes no further
  (`ip_check_mc_rcu`); a message of IGMP itself is for all of the group. The groups
  outlast the device's being down, and end with it or with a MTU below 68. An address
  that comes over rtnetlink with `IFA_F_MCAUTOJOIN` is a group that the device joins
  (`igmp::add_address`), and leaves with the address. An IPv4 address keeps the flags
  that it is added with, but for those that only IPv6 has, and rtnetlink shows them.
- The Internet Group Management Protocol (RFC 1112, RFC 2236, RFC 3376) tells the link
  of them. In version 3 what is joined, left or filtered in another way is reported to
  224.0.0.22 as often as the robustness says, at random times within
  `igmpv3_unsolicited_report_interval`; in versions 1 and 2 a joined group is reported to
  itself `net.ipv4.igmp_qrv` times, within `igmpv2_unsolicited_report_interval`, and in
  version 2 the host that reported it last tells 224.0.0.2 of its end. Reports come from
  the address of the device, or 0.0.0.0 without one, with a TTL of 1, TOS 0xc0, the
  don't-fragment bit and the Router Alert option, and are no longer than the MTU.
  224.0.0.1 is never reported, and nothing of 224.0.0.0/24 while
  `net.ipv4.igmp_link_local_mcast_reports` is 0. At most 32 queries wait for each device,
  of which a pass looks at 8, and a device keeps 1024 groups that it has left to tell
  routers of. The robustness and the intervals are those of the querier, or `igmp_qrv`
  (2). After a query of version 1 or 2 the device speaks that version until the router
  has been silent for long enough, unless `force_igmp_version` (that of `conf.all`
  first) says which one. While an old version is spoken, the report of another host
  makes that of this one needless.
- RTM_GETMULTICAST for AF_INET dumps the groups with their users, and
  `RTNLGRP_IPV4_MCADDR` hears of each that comes or goes (`netlink_route::mcaddr4`).
- IPv6 address and route registries are keyed by immutable network-namespace
  ID internally. Source selection, local-address tests, route lookup,
  rtnetlink/proc snapshots, and final namespace teardown use the caller's
  namespace; identical interface/address/prefix values may coexist without
  cross-namespace visibility.

### DNS (`pkt_dns`)
- **RFC 1035** — Domain Names — Implementation and Specification
  (P. Mockapetris, Nov 1987). §4 messages, §4.1.4 name
  compression (length-prefixed labels + 0xC0xx 14-bit pointer).
- **RFC 3596** — DNS Extensions to Support IPv6 (TYPE_AAAA = 28).
- **RFC 6891** — EDNS(0) (TYPE_OPT = 41).
- Surfaced: `DnsHeader::encode/decode` with opcode + rcode +
  flag-bit accessors, `encode_name` / `decode_name` (with hop-
  capped pointer-chasing), `Question` + `ResourceRecord`
  encode/decode, `build_a_query` convenience, opcode + rcode +
  RR type + class constants.

**No GPL Linux source consulted.**

## 12. App-layer codecs (`pkt_dhcp`, `tls`, `http`, `pkt_mdns`)

The networking axis cycle continued past raw L4 codecs into the
app-layer protocols a usable kernel network stack needs the moment
its Ethernet driver brings up a link. References (public-only):

### DHCPv4 (`pkt_dhcp`)
- **RFC 2131** — Dynamic Host Configuration Protocol (R. Droms,
  Mar 1997). §2 BOOTP-derived 240-byte fixed header.
- **RFC 2132** — DHCP Options and BOOTP Vendor Extensions
  (S. Alexander & R. Droms, Mar 1997). All numbered options.
- **RFC 951 / 1497** — BOOTP base + 0x63825363 magic cookie.
- Surfaced: `DhcpHeader::encode_into`/`decode`, options iterator
  + builders, message-type constants
  (DISCOVER/OFFER/REQUEST/DECLINE/ACK/NAK/RELEASE/INFORM), and
  `build_discover` / `build_request` convenience.

### TLS 1.3 record-layer (`tls`)
- **RFC 8446** — TLS 1.3 (E. Rescorla, Aug 2018). §5.1 Record
  Layer (5-byte TLSPlaintext header — type / legacy_record_version
  / length). §4 Handshake Protocol (1-byte msg_type + 24-bit BE
  length). §6 Alert Protocol (level + description). §B.1–B.4
  ContentType / HandshakeType / AlertDescription / ExtensionType
  enumerations.
- Surfaced: `Record::encode/decode` with the (1<<14)+256 ciphertext
  ceiling, `HandshakeMessage::encode/decode` with 24-bit BE length,
  `Alert::encode/decode`, `record_for_handshake` /
  `record_for_alert` builders that pin the spec-required
  legacy_record_version = 0x0303 invariant. Constants for
  ContentType / HandshakeType / AlertDescription / common
  ExtensionType values (server_name = 0, supported_versions = 43,
  key_share = 51, etc.). **No crypto** — codec-only.

### TLS 1.3 client (`tls_client`, `tls_crypto`, `tls_x25519`, `tls_x509`)
- **RFC 8446** — TLS 1.3 (E. Rescorla, Aug 2018). §4.1.2 ClientHello
  (extension order: SNI, renegotiation_info, supported_groups,
  session_ticket, key_share, supported_versions,
  signature_algorithms, psk_key_exchange_modes, record_size_limit).
  §4.1.3 ServerHello + HelloRetryRequest (magic random, cookie as
  first extension, second HRR is fatal). §7.1 key schedule
  (Derive-Secret / HKDF-Expand-Label, transcript hashes; the
  KeyUpdate "traffic upd" context is EMPTY, not the empty hash).
  §7.2 KeyUpdate (ratchet both directions). §5.2 AEAD record
  protection (nonce = IV XOR seq, AAD = 5-byte header, inner
  plaintext split on the last non-zero byte). §4.4.2 Certificate
  (X.509 chain, SAN else CN hostname, single-label wildcard).
  §4.6.1 NewSessionTicket (parsed, discarded — no PSK resumption).
  **RFC 8448** — §3 full-handshake test vectors (fixture anchor).
  **RFC 7748** — §5.2 X25519 (Montgomery ladder, all-zero shared
  secret rejected). **draft-ietf-tls-ecdhe-mlkem-05** — §4
  X25519MLKEM768 (group 0x11ec): shares and shared secret ML-KEM-768
  part first. **draft-ietf-tls-mldsa** — SignatureSchemes mldsa44 /
  mldsa65 / mldsa87 (0x0904–0x0906): pure ML-DSA, empty context, key
  of the scheme's parameter set. **RFC 9881** — ML-DSA in X.509
  (`id-ml-dsa-44/65/87` = 2.16.840.1.101.3.4.3.17/18/19, parameters
  absent, raw key / signature in the BIT STRINGs).
- Surfaced: `TlsClient::connect` / `send_app_data` /
  `recv_app_data` / `close` / `negotiated_cipher` over a
  `Transport` trait (`SliceTransport` for fixtures, `TcpTransport`
  over `tcp::core`); `ClientConfig` (server_name, roots, offered
  suites/groups/sig-algs — default sig-algs `tls_client::DEFAULT_SIG_ALGS`
  —, `key_share_groups`, hostname-check flag); `RootStore`
  (empty by default, `add_root_der` provisioning; a pinned
  non-CA cert authenticates only itself as a leaf, never as an
  issuer). Production ciphersuites (`Cipher`): TLS_AES_128_GCM_SHA256
  (0x1301), TLS_AES_256_GCM_SHA384 (0x1302) and
  TLS_CHACHA20_POLY1305_SHA256 (0x1303); a ServerHello selecting a
  suite not offered is refused. Record protection, the key schedule
  and every signature check run on the kernel crypto API (the
  plain X25519 key share does not): per direction and key change one
  `alloc_aead` transform
  (`gcm(aes)` / `rfc7539(chacha20,poly1305)`, any implementation, as
  Linux's software TLS path takes); HKDF and the transcript hash over
  `hmac(sha256|sha384)` / `sha256|sha384` (`tls_crypto::SuiteHash`);
  signatures through `tls_crypto::verify` (`SigAlgorithm` over
  `SigHash` SHA-256/384/512; `PubKey::Rsa` is a DER `RSAPublicKey`):
  `alloc_sig` `ed25519`, `ecdsa-nist-p256|p384|p521`,
  `pkcs1(rsa,sha256|sha384|sha512)`, `mldsa44|mldsa65|mldsa87`
  (`SigAlgorithm::MlDsa(ParamSet)` / `PubKey::MlDsa { set, key }`, the
  scheme's set must be the key's); RSASSA-PSS (no Linux algorithm)
  is RSAVP1 on `alloc_akcipher("rsa")` with EMSA-PSS-VERIFY and MGF1
  in `tls_crypto` over the API's hashes. RSA moduli are the sizes the
  API's `rsa` takes (Linux `rsa_check_key_length`: 512–4096 bits);
  others fail as unsupported. A signature that is not `k` octets is
  invalid (RFC 8017 §8.1.2/§8.2.2 step 1).
  `tls_crypto::TLS_SCHEMES` is the SignatureScheme table. Groups:
  X25519MLKEM768 (preferred; the crypto API's `x25519-mlkem768` KEM,
  left out when that is not registered) and X25519. The default
  ClientHello carries a share for both, so a server without the hybrid
  completes in one round trip; a HelloRetryRequest may select either
  offered group that has no share yet, and the ServerHello must then
  answer that group. Signature schemes offered: mldsa44, mldsa65,
  mldsa87, rsa_pkcs1_sha256, ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
  ecdsa_secp521r1_sha512, rsa_pss_rsae_sha256/384/512, ed25519,
  rsa_pkcs1_sha384/512. A CertificateVerify under a scheme not in
  `offered_sig_algs`, or under rsa_pkcs1_* (RFC 8446 §4.4.3: RSA
  CertificateVerify is PSS only), is `TlsError::DecodeError`. X.509 (`tls_x509`): `Spki::Rsa { n, e, der }`,
  `EcP256` / `EcP384` / `EcP521`, `Ed25519`; `SigAlg::RsaPkcs1(hash)`
  (sha256/384/512WithRSAEncryption), `SigAlg::RsaPss { hash, salt_len
  }` (RFC 4055 parameters read: SHA-256/384/512 with MGF1 over the same
  hash, trailer 1; absent / SHA-1 defaults unsupported),
  `SigAlg::Ecdsa(hash)` (ecdsa-with-SHA256/384/512), `SigAlg::Ed25519`,
  `SigAlg::MlDsa(ParamSet)` and `Spki::MlDsa { set, key }` (RFC 9881;
  parameters present — even NULL — in the key or either signature
  algorithm, or a key of the wrong length, are malformed); an
  AlgorithmIdentifier with trailing elements is malformed. Cert validity uses
  an injected `now_unix`; the caller owns clock accuracy (no SNTP/NTP
  client in tree).

### HTTP/1.1 framing (`http`)
- **RFC 9112** — HTTP/1.1 (R. Fielding et al, June 2022). §3
  Message Format. §4 Request Line. §5 Status Line. §6 Field Lines.
  §7.1 Chunked Transfer Coding.
- Surfaced: `RequestLine::encode/decode`, `StatusLine::encode/
  decode`, `parse_headers` + `append_field` + `append_end_of_headers`
  with OWS trimming, `iter_chunks` / `encode_chunk` for chunked
  bodies including chunk-ext stripping, terminating zero-length
  chunk handling.

### mDNS / DNS-SD (`pkt_mdns`)
- **RFC 6762** — Multicast DNS (S. Cheshire & M. Krochmal, Feb
  2013). §5 transport (UDP port 5353, IPv4 224.0.0.251 / IPv6
  FF02::FB). §10.2 cache-flush bit at top of CLASS in answers.
  §18.12 unicast-response bit at top of QCLASS in questions.
- **RFC 6763** — DNS-Based Service Discovery. §4 service-type
  browsing via PTR queries for `_service._proto.local`. §6 TXT
  records: 1-byte-length-prefixed key=value strings.
- **RFC 2782** — DNS SRV records (priority + weight + port +
  target).
- Surfaced: multicast address constants, class-helper functions
  for the cache-flush + unicast-response top bits, query/response
  header builders that pin the mDNS conventions (id=0, AA=1 on
  responses), TXT RDATA build + parse, `SrvRecord` encode/decode
  on top of the existing DNS name codec, `services_meta_name`
  + `service_browse_name` helpers.

**No GPL Linux source consulted.**

## 13. NTP, WebSocket, DHCPv6, ICMP-extra + IGMPv3 codecs

The networking axis cycle continued past app-layer protocols into
the time-sync, real-time-streaming, IPv6-config, and IPv4-error /
multicast layers a kernel network stack also needs.

### NTPv4 (`pkt_ntp` + `sntp`)
- **RFC 5905** — Network Time Protocol Version 4 (D. Mills et al,
  June 2010). §6 NTP timestamp format. §7.3 Packet Header Variables.
  §7.5 Packet Header Format. §7.4 Kiss-o'-Death. §8 on-wire protocol
  (`theta = 1/2 * [(T2-T1) + (T3-T4)]`, `delta = (T4-T1) - (T3-T2)`,
  bogus check, delay clamp). §14 SNTP (single server). §16 UDP port
  123. Appendix A `STEPT` 0.128 s, `PANICT` 1000 s.
- **RFC 868** — referenced for the historical 1900-01-01 NTP prime
  epoch.
- Surfaced: `NtpHeader::encode/decode` (LI/VN/Mode byte packing,
  signed Poll + Precision, BE 16.16 short-fixed-point Root Delay /
  Root Dispersion, 4-byte Reference ID, four 64-bit timestamps).
  `unix_to_ntp` / `ntp_to_unix` with the 2_208_988_800-second epoch
  offset. `client_request` SNTP-style builder.
- Surfaced (`sntp`, issue #1764): `SntpConfig` (explicit server IPv4,
  no default, no hardcoded pool), `exchange` (UDP socket API:
  ephemeral bind + connect + send/recv with deadline, `drain_pump`
  while waiting), `validate_reply` (§9.2 format checks, §8 bogus
  check, KoD), `compute_offset_delay`, `resolve_server` (DNS A
  lookup, caller-chosen name), `discipline_sample` /
  `sync_once` (feed the sample to `narf_time::ntp::apply_sample`).
  Surfaced (poll daemon, issue #1956): `PollConfig` (SNTP defaults
  minpoll 6 / maxpoll 10, §13), `PollState` (pure §13 adaptation:
  step up after two stable rounds, step down on failure; §7.4 KoD
  policy — RATE backs off one exponent, DENY/RSTR demobilise),
  `poll_round` (one `sync_once` + transition, fixture-tested
  end-to-end), `poll_daemon` / `start_poll_daemon` (exchange first,
  then sleep 2^poll seconds between rounds; stops on demobilise).
  Surfaced (issue #1955 bullet 2): `select_server` (explicit server
  wins, else first DHCP option-42 NTP server in `DhcpLease.ntp`),
  `SntpConfig::with_dhcp_fallback`, `sync_once_with_lease`
  (`NoServer` when neither source names a server).
  Out of scope: authentication (no MAC/Autokey/NTS),
  multi-server selection (§9/§10, waits on a second source
  existing), IPv6.

### WebSocket (`ws`)
- **RFC 6455** — The WebSocket Protocol (I. Fette & A. Melnikov,
  Dec 2011). §5.2 base framing (FIN + RSV1-3 + 4-bit opcode + MASK
  + 7-bit / 16-bit / 64-bit length encodings). §5.3 client → server
  masking (4-byte key XOR). §5.5 control-frame ≤ 125 bytes
  invariant. §7.4 status codes.
- Surfaced: `Frame::encode/decode` covering the full length ladder,
  client masking unwound on decode, opcode + close-status
  constants, builders (`text_frame` / `binary_frame` /
  `close_frame` / `ping_frame` / `pong_frame`), control-frame size
  enforcement. Validation (issue #4123): decode rejects fragmented
  control frames (§5.5), reserved opcodes and RSV bits with no
  extension negotiated (§5.2), non-minimal length encodings (§5.2),
  1-byte Close payloads (§5.5.1), and reserved/local-use-only Close
  status codes 1004/1005/1006/1015 on the wire (§7.4.1); encode
  refuses the same. The codec is role-agnostic by design: §5.1
  masking-direction enforcement and any maximum frame/message size
  cap stay with the caller, which knows its role and buffering
  policy (documented in `net/src/ws.rs`).

### DHCPv6 (`pkt_dhcpv6`)
- **RFC 8415** — DHCPv6 (T. Mrugalski et al, Nov 2018). §8 Message
  Formats. §9 Client/Server message header (4 bytes — msg-type +
  24-bit transaction-id). §9.1 Relay Agent header (34 bytes). §21
  Options. §11 DUID format.
- **RFC 3315** — original DHCPv6 layouts that 8415 inherits.
- Surfaced: `DhcpV6Header::encode/decode`, `RelayHeader::encode/
  decode`, full message-type constant set
  (SOLICIT/ADVERTISE/REQUEST/CONFIRM/RENEW/REBIND/REPLY/RELEASE/
  DECLINE/RECONFIGURE/INFORMATION_REQUEST/RELAY_FORW/RELAY_REPL),
  selected option codes (CLIENTID, SERVERID, IA_NA/IA_TA/IA_PD,
  IAADDR, ORO, ELAPSED_TIME, RAPID_COMMIT, DNS_SERVERS,
  DOMAIN_LIST, …), DUID-LL builder, ORO + Rapid Commit + Elapsed
  Time appenders, `build_solicit` convenience.

### ICMPv4 errors + IGMPv3 (`pkt_icmp_extra`)
- **RFC 792** — Internet Control Message Protocol (J. Postel, Sep
  1981). Type 3/4/5/11/12 messages.
- **RFC 1191** — Path MTU Discovery (next-hop MTU at low 16 bits of
  rest-of-header on a Fragmentation-Needed Destination Unreachable).
- **RFC 3376** — IGMPv3 (B. Cain et al, Oct 2002). §4.1 Membership
  Query, §4.2 Membership Report, §4.2.4 Group Record format.
- Surfaced: ICMP error builders (Destination Unreachable with
  `build_fragmentation_needed`, Time Exceeded, Redirect),
  `IcmpError::decode` with checksum verification, IGMP type
  constants, IGMPv3 Membership Query decoder, `GroupRecord`
  encode/decode, `build_v3_report` Membership Report builder with
  installed checksum.

**No GPL Linux source consulted.**

## 14. HTTP/2, STUN, MQTT v5, VLAN+LLDP codecs

The networking-axis cycle continued past the time-sync / streaming
layer into modern app-layer + L2 protocols a kernel network stack
needs to peer with on real wire.

### HTTP/2 (`http2`)
- **RFC 9113** — HTTP/2 (M. Thomson & C. Benfield, June 2022).
  §3.4 Connection Preface. §4.1 Frame Format (9-byte header:
  24-bit length + 8-bit type + 8-bit flags + reserved bit + 31-bit
  stream id). §6 Frame Definitions. §6.5.2 SETTINGS parameters.
  §7 Error Codes.
- Surfaced: `FrameHeader::encode/decode` (with the R-bit masking
  invariant), `build_frame` generic, SETTINGS payload encoder/
  parser, `build_window_update` / `build_rst_stream` / `build_ping`
  (with ACK flag) / `build_goaway`. Full frame-type + flag-bit +
  SETTINGS-parameter + error-code constant set, plus the 24-byte
  CLIENT_PREFACE.

### STUN (`stun`)
- **RFC 8489** — Session Traversal Utilities for NAT (M. Petit-
  Huguenin et al, Feb 2020). §5 Message Structure (20-byte fixed
  header with magic cookie 0x2112A442 + 96-bit transaction id).
  §6 Base Attributes. §14 Method Numbering.
- Surfaced: `message_type` / `parse_message_type` covering the
  interleaved method+class bit packing, `StunHeader::encode/decode`
  (with magic-cookie verification), TLV iterator + builder with
  4-byte attribute alignment per §6, XOR-MAPPED-ADDRESS encode/
  decode (XORing port and IPv4 address with the magic cookie),
  ERROR-CODE encode/decode (3-bit class + 8-bit number split),
  `build_binding_request` convenience.

### MQTT v5 (`mqtt`)
- **OASIS MQTT v5.0 Standard** (7 March 2019). Public.
  §2.1 Fixed Header. §2.1.4 Remaining Length VarInt (1-4 bytes,
  7-bit per byte continuation). §3.1 CONNECT Packet (Protocol
  Name "MQTT" + level 5 + Connect Flags + Keep Alive +
  Properties + Client ID payload). §3.3 PUBLISH. §3.13 PINGREQ.
  §3.14 DISCONNECT.
- Surfaced: VarInt encode/decode (with 4-byte cap rejection),
  `FixedHeader::encode/decode`, MQTT UTF-8-string append/decode,
  `build_connect_v5`, `build_publish_v5` (DUP/QoS/retain in fixed-
  header flags), `build_pingreq`, `build_disconnect_v5`. Full
  packet-type + connect-flag + reason-code + property-id constants.

### VLAN 802.1Q + LLDP 802.1AB (`pkt_l2`)
- **IEEE 802.1Q-2018** — Bridges and Bridged Networks. §9.6 TPID
  values 0x8100 (C-VLAN) + 0x88A8 (S-VLAN, "QinQ"). §9.6.2 TCI
  layout (PCP + DEI + VID).
- **IEEE 802.1AB-2016** — LLDP. §8.1 EtherType 0x88CC + nearest-
  bridge multicast MAC 01:80:C2:00:00:0E. §8.4 TLV format
  (7-bit Type + 9-bit Length packed into 2 bytes BE). §8.5
  mandatory + optional TLVs (Chassis ID / Port ID / TTL /
  System Name / System Capabilities / Management Address /
  End-of-LLDPDU sentinel).
- Surfaced: `VlanTag::encode/decode`, `iter_tlvs` over an LLDPDU,
  `append_tlv` + builders for Chassis ID / Port ID / TTL /
  System Capabilities / End-of-LLDPDU, `parse_ttl`, full subtype +
  capability-bit constant set.

**No GPL Linux source consulted.**

## 15. CoAP, GRE, SCTP, TFTP codecs

The networking-axis cycle continued past app-layer + L2 into IoT,
tunneling, multi-stream transport, and netboot protocols.

### CoAP (`pkt_coap`)
- **RFC 7252** — The Constrained Application Protocol (Z. Shelby et
  al, June 2014). §3 message format. §3.1 option format with
  Delta + Length nibbles + 13 / 14 / 15 extended forms. §5.10
  registered options. §12.1 message codes (request methods +
  response codes class.detail).
- Surfaced: `Header::encode_into/decode` (with version + TKL +
  bad-token-length rejection), `append_option` + `parse_options_and_payload`
  with the 13 / 14 / 15 nibble extension form, payload-marker
  handling, response-code split, `build_get_request` for the
  `.well-known/core` browsing convention.

### GRE (`pkt_gre`)
- **RFC 2784** — Generic Routing Encapsulation (D. Farinacci et al,
  March 2000). §2.1 4-byte fixed header (flags + version + protocol
  type) + optional 16-bit checksum + 16-bit reserved.
- **RFC 2890** — Key and Sequence Number Extensions to GRE (G.
  Dommety, September 2000). K and S flags adding optional 32-bit
  Key + 32-bit Sequence Number.
- Surfaced: `GreHeader::encode/decode`, `build` builder with
  optional Checksum / Key / Sequence + automatic CRC-style
  ip-checksum installation, `verify` for received packets, full
  flag-bit + helper accessor set.

### SCTP (`pkt_sctp`)
- **RFC 9260** — Stream Control Transmission Protocol (R. Stewart
  et al, June 2022). §3.1 12-byte common header. §3.2 chunk header
  format. §3.3 chunk types (INIT/INIT-ACK/COOKIE-ECHO/COOKIE-ACK/
  DATA/SACK/HEARTBEAT/HEARTBEAT-ACK/ABORT/SHUTDOWN/ERROR/PAD).
- **RFC 3309** — SCTP Checksum (CRC-32C / Castagnoli, polynomial
  0x1EDC6F41, transmitted in *little-endian* byte order on the
  wire).
- Surfaced: `CommonHeader::encode/decode`, `iter_chunks` walking
  with 4-byte alignment padding, `append_chunk` builder,
  `build_data_value` for the §3.3.1 DATA chunk body (TSN +
  Stream ID + Sequence + PPID + user data), `crc32c` standalone
  and `compute_checksum` / `build_packet` / `verify_packet`
  end-to-end with the LE-on-wire SCTP convention.

### TFTP (`pkt_tftp`)
- **RFC 1350** — The TFTP Protocol Revision 2 (K. Sollins, July
  1992). §5 packet formats. Opcodes RRQ / WRQ / DATA / ACK / ERROR.
- **RFC 2347** — TFTP Option Extension (G. Malkin & A. Harkin, May
  1998). OACK packet (opcode 6) carrying the server-acknowledged
  options.
- Surfaced: `Packet` enum encode/decode covering RRQ / WRQ / DATA /
  ACK / ERROR / OACK including options on requests + OACK,
  full mode + error-code constant set, NUL-terminated string codec
  with unterminated-buffer rejection.

**No GPL Linux source consulted.**
