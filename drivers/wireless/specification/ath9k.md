# ath9k — Specification

> Status: **AR9285 retained legacy station with optional measured HT20/1SS
> long-GI, RX STBC1, native RTS/CTS, recipient BA, two-MPDU and larger sender
> BA, four-AC EDCA (§3.1–§3.4, §3.7), channel1–13 cold generations (§3.5),
> full20/40 and SGI40 (§3.6), factory field order (§3.8), station
> NETWORK_SLEEP (§3.9) and periodic calibration/ANI (§3.10).** These pass the
> native software suites on x86_64 and aarch64. AR2427 (`168c:002c`, AR9285
> silicon with HT bonded out) shares the legacy owner with every HT/BA source
> closed. Idle FULL_SLEEP (§3.11) passes on x86_64; aarch64 is pending.
> The AR5416/AR5418, AR9160, AR9280, AR9287 and AR9300 legacy20 stations
> pass on x86_64 with aarch64 pending; AR9580 passes on both. AR9462,
> AR9485/AR1111 and AR9565 remain in progress (§8). The crate builds
> built-in or as the loadable `ath9k.ko` (§3). Physical EEPROM, calibration,
> RF and DMA acceptance is pending for every part.

## 1. Purpose & scope

The matched PCIe parts are AR9285 (`168c:002b`), AR2427 (`168c:002c`,
Linux's AR9285 silicon with 802.11n bonded out), AR5416/AR5418
(`0023`/`0024`), AR9160 (`0027`), AR9280 (`0029`/`002a`), AR9287
(`002d`/`002e`) and the AR9003 family: AR9300 (`0030`), AR9485/AR1111
(`0032`/`0037`), AR9580 (`0033`), AR9462 (`0034`) and AR9565 (`0036`).
Each part has its own owner and scope (§8); a part is not implemented
merely because Linux supports it.
This is a soft-MAC radio: unlike ath10k it does not use a downloadable
WLAN firmware to supply MLME and hardware programming.

## 2. Assumptions

The PCI dispatcher grants exclusive function authority. Probe verifies
inherited bus mastering and memory decoding are off with INTx masked.
BAR sizing/mapping runs within the capability invocation while decoding
is off; verified memory decoding is enabled after BAR restoration. The
device-typed BAR0 covers registers through `0xd387`.
AR9285-specific writes follow a checked silicon revision.

## 3. Public interface

The admitted AR9285 `additional_channels`, `channel_retuning`, `ht40`,
`sgi40`, `larger_tx_aggregates`, `factory_profile_selection`,
`station_network_sleep` and `periodic_calibration` programs pass the release
and native gates on x86_64 and aarch64. Physical measurements, signed
board/deployment programs and actual-device RF/power/interoperability
acceptance remain separate.

- The crate builds built-in (the default `builtin` feature) or as the
  loadable `ath9k.ko` (`--no-default-features --features module`). The module
  runs the same chip owners over the KABI (`src/ath9k/platform/`) and
  registers every built-in PCI ID under the single match name
  `ath9k-module`, so loading it never replaces a built-in match. One radio is
  bound at a time. Its netdev and wiphy reach the stack through the netif
  bridge and the `WIFI` family host (`iface_module.rs`); nl80211 power-save
  control, WoW, the userspace SME and system suspend/resume are built-in
  only. Module unload runs the bound owner's removal.
- `register()` installs the AR9285 (`ath9k`) and AR2427 (`ath9k-ar2427`)
  PCI matches and every other owner's table (§8);
  `ar9285_silicon()` is the shared exact AR9285/AR2427 vendor/device gate.
  Linux `hw.c::ath9k_hw_init` accepts `AR2427_DEVID_PCIE` with the same
  AR9285 silicon revision, `eeprom_4k.c` map and AR9002 reset/INI path, and
  `hw.c::ath9k_hw_fill_cap_info` clears `ATH9K_HW_CAP_HT` for that ID only.
  AR2427 therefore runs the identical probe, calibration, legacy packet and
  station owner, while `ht::Facts::new` (and thus every HT20, RX STBC, RX BA
  and sender BA grant) admits only `0x002b`. The bound-driver record names
  `ath9k-ar2427`. Smokes `smoke_ar2427_bonded_out_ht_never_reaches_measured_facts`
  and the two-ID `smoke_ar9285_native_packet_revocation_precedes_config_dma_and_mmio`
  cover the gate. Physical AR2427 acceptance is pending like AR9285.
- `probe()` reads the complete factory calibration image after Linux's
  bounded power-on/warm-reset sequence. It retains the controller instead
  of constructing and immediately discarding an `Arc`.
  It reads the upstream bridge's existing ASPM policy through the current
  child device capability and applies AR9285 device-local SerDes/WA/PM
  workarounds only when L0s/L1 is enabled. Reset/resume repeats that
  discovery; the retained D0 obligation supplies the D3 workaround half
  after cold reset and before FULL_SLEEP during system suspend. Neither
  endpoint nor shared-bridge Link Control is changed.
- `with_controller()` provides read-only `Ath9k` inspection; it returns `None`
  while the retained async mutex is busy. Address ownership remains retained
  independently of that inspection lock, including after a failed probe.
- `Ath9k::identity` exposes the silicon revision, validated unicast MAC,
  EEPROM version, factory regulatory-domain values, and chain masks.
- `Ath9k::calibration()` exposes the complete 376-byte normalized
  `ar5416_eeprom_4k` image for later PHY calibration programming.
- `Ath9k::baseband` reports `BasebandPrepared`: initially the 2412 MHz
  reference, then the exact selected channel after a cold retune, with the selected EEPROM high-power gain/SYNTH9 XE2 variant and count
  of programmed INI rows. Successful preparation also applies normalized
  EEPROM modal/RF board values, the interpolated detector/PDADC table, and
  legacy20 CCK/OFDM/HT20 target-power registers limited by factory CTL and
  an explicit zero-dBm ceiling.
  It includes native 20MHz mode/timeout overrides, single RX/calibration/TX
  chain masks, RF mode, frequency-dependent delta slope and EEPROM spur
  filtering/mask programming after the full INI tables.
  It records inactive register preparation, not channel authorization or
  a calibrated/operational PHY.
- Errors distinguish absent/mismatched silicon, timeout, invalid EEPROM
  magic/length/checksum/version, invalid factory identity and
  `BadCalibration` for malformed or unusable detector intercepts, target
  power piers, CTL edges or unsupported factory regulatory identity.
  `Policy` rejects missing/unqualified live channel permission and `BadState`
  rejects an active engine or a repeated calibration attempt.
- `calibrate_radio()` initially continues channel1/full-rate/20MHz; cold
  retunes repeat the same complete chain for the selected channel (§3.5).
  Probe queues the same retained owner in executor context and drives background
  provisioning via `drive_scheduled` across 120 attempts with 500 ms intervals. It obtains the
  shared authenticated regulatory policy, requires `trusted_net_authority`, intersects every overlapping rule
  and the full occupied span, and requires the initial nonnegative budget
  (at most20dBm) with no DFS/indoor-only qualification assumption. Factory
  CTL, target powers and antenna reduction constrain every written rate before
  PHY activation. Provisioning failures before the attempt leave it retryable;
  a started, failed or dropped attempt cannot be replayed or replaced without
  an independently proved reset.
- `Ath9k::radio_state()` reports `New`, `Running`, `Ready` or `Failed`;
  `radio_calibration()` returns country, frequency and selected host ceiling,
  native PA offset, IQ correction and measured/sanitized noise floor only
  after all phases complete. Those diagnostics do not bypass the later
  packet owner. No factory key, country or transmit budget
  is inferred from an unauthenticated AP.
- The same retained calibration owner continues through MAC/PCU preparation,
  complete hardware-key-cache clearing and owned non-EDMA TX/RX allocation.
  `calibrate_radio()` can continue an already `Ready` calibration receipt when
  packet preparation has not started; it never replays a partial packet attempt.
  Native allocation and register/configuration access execute inside current
  PCI capability invocation. Unsupported per-domain IOMMU mappings are refused.
- The retained `station::Radio` and its `interface::Device` implement the
  public wireless/netdev paths without replacing the packet owner. The initial
  profile is channel1/2412MHz, 20MHz, negotiated legacy CCK/OFDM, Open or
  WPA2-PSK/CCMP with host MLME/RSNA/crypto. Entropy failure rejects authentication.
  Original observed RSN/RSNX bodies reach shared security admission. Carrier,
  controlled-port state and exact native terminal TX receipts precede kernel
  DHCP and Ethernet/IP delivery. The exact transmitted M4 bytes must match
  the retained reply before key/port commit.
- Legacy DATA rates cover the actual association-response intersection from
  1 to 54 Mbps. Management/EAPOL use the lowest negotiated basic bitrate;
  probe requests retain their driver-owned 1 Mbps discovery rate. Bitmap
  order is never substituted for bitrate order (OFDM6/9 lie below CCK11).
  Unicast DATA programs up to four distinct descending native retry series,
  per-series packet durations, single-chain selectors and factory-limited
  power fields. Only exact terminal descriptor/queue-idle receipts train the
  retained adaptive controller. A native fallback selects the actual final
  rate, failure lowers it and eight clean native DATA receipts probe the next
  supported bitrate. FIFO/filter/descriptor/TXOP conditions supply no RF-rate
  evidence. Invalid/unprogrammed FinalTxIdx or modified descriptors close the
  owner; pending/RX/security receipts cannot train it. This provides no HT,
  aggregation or performance measurement claim for the legacy profile.
- The facade advertises four active-scan SSIDs and no caller probe IEs.
  Directed binary SSIDs and wildcard discovery use actual broadcast Probe
  Requests through the same calibrated descriptor/DMA owner. Empty active
  input becomes one wildcard; SSIDs are bounded to 32 bytes before I/O.
  Driver-owned CCK/OFDM rate and the actual current channel elements precede
  publication. Each
  probe waits for its exact native terminal TX completion within the total
  bounded dwell; broadcast completion does not claim an over-air ACK.
  Current signed policy, PCI authority and RF-silent input constrain every
  publication. Discovery is limited to unassociated generations; §3.5 adds
  real cold retunes for multi-channel scans. Scans while associated return
  Busy without changing carrier. Failure or
  cancellation hides the partial cache, closes the owner and retains DMA.
- Synchronous bounded packet progression services polled RX/TX with hardware
  IRQs masked unless MSI or optional source-qualified station PS is active. Every transmit rechecks current signed policy and factory
  RF-silent GPIO state; metadata and packet publication share terminal closure.
  Disconnect, cancellation, peer loss, policy loss or ambiguous completion
  closes the initial profile permanently and retains every published mapping.
- Missed beacons alone never end an open link. `station.rs` runs
  `narf_wireless::conn_monitor` (mac80211's `ieee80211_mgd_probe_ap`): seven
  missed beacons, or 30 s without a frame to this station or an ACK, make it
  send a Null frame at the basic rate, on an HT link a QoS Null frame of TID 7
  (QCU of AC_VO under the QoS program). `Packet::submit` admits exactly that
  Null form. An ACK for any frame, a beacon or a probe response keeps the link.
  Two unanswered Null frames, or 500 ms without a TX status, close the
  generation as `Error::ConnectionLost`, reported as reason 4. The start of a
  poll after missed beacons is reported as the CQM beacon-loss event, by the
  module through `OP_CQM`. The four-way handshake keeps its own 5 s deadline.

### 3.1 Optional AR9285 revision2 HT20 continuation

The same retained non-EDMA owner can opt into channel1/2412MHz HT20, one
stream, MCS0..7 **long GI only**. The implemented INI recipe is AR9285_1_2;
this new profile requires silicon revision2, full376-byte checked EEPROM,
11G capability, the EEPROM N_2G_HT20 disable flag clear and RX/TX chain1.
AR9285 has no SGI20 hardware capability: the AR9002 descriptor GI bit does
not establish one. Local RX and hardware TX both retain mandatory MCS0..7;
the measured record may narrow actual TX selection independently. Local RX
STBC1 follows Linux `common-init.c::ath9k_cmn_setup_ht_cap` for AR9280-and-later
silicon, including AR9285; single-chain TX STBC remains disabled. Native RX
STBC admission requires the actual AP's TX_STBC in both the observed offer
and successful association response. AP RX_STBC alone supplies no such
proof. The optional coding is bound into the exact new qualification identity
and opaque driver profile; no caller flag enables it. No LDPC, greenfield,
HT40 or TX A-MSDU is enabled. The separate recipient BA continuation is §3.2;
TX BA remains absent.

`Ath9k::ht20_qualification_request()` exposes the exact factual `identity`,
`mac` and external `filename` after the completed one-shot calibration.
It grants no emission. The identity hashes chip/subsystem/revision, complete
normalized EEPROM and chains, selected INI/gain/SYNTH9 recipe, actual retained
calibration results, the seven actual power-register words, local capability,
descriptor/padding/rate/duration/queue recipe and static operating envelope.
The identity includes directional RX_STBC1 and native RTS/CTS trains; an
older recipe's signed measurements cannot authorize these additions.
The optional external file is
`ath9k/ar9285-ht20-v1-<twelve lowercase MAC hex digits>.bin`, opened through
the trusted signed-asset loader. No such binary, signature or measurements
are supplied by this codebase. Unlike other families, ath9k had **no measured
legacy emission grant** to extend; this is a distinct new `N85H` contract
layered on the actual EEPROM, calibration and current regulatory policy.

The little-endian160-byte v1 signed body is:

| Offset | Field |
| --- | --- |
| 0 | `N85H`, version:u16=1, header length:u16=160, total length:u32=160 |
| 12 | PCI vendor:u16=0x168c, device:u16=0x002b |
| 16 | Exact request SHA-256 identity[32] |
| 48 | Factory MAC[6], primary:u8=1, width:u8=20, chain:u8=1, GI:u8=0 |
| 58 | Antenna upper bound:i16 half-dBi, signed board EIRP ceiling:i16 half-dBm |
| 62 | Nonzero selected TX MCS0..7 bitmap:u8; reserved:u8=0 |
| 64 | Twenty-one measured conducted upper bounds:i16 half-dBm: global/calibration/retry/transient maximum, twelve legacy rates in driver bitmap order, eight HT MCS0..7 LGI rates |
| 106 | Reserved[54]=0 |

The signed antenna bound cannot undercut the retained factory antenna gain.
The signed maximum must cover every per-rate peak. Every peak plus antenna
upper bound must fit the signed board ceiling and every overlapping current
host rule; the original calibration ceiling/country must still fit as well.
The signer attests the **complete static temperature, supply, antenna/posture
and Bluetooth envelope**, including calibration, responses, retries and mode
transients; an initial temperature sample or EEPROM target table is not such
a measurement. Periodic tracking is not inferred. Asset cap invocation and
current PCI/domain/RF-silent checks surround actual native accesses. Power,
HT20/chain, key-cache-invalid, FIFO/workaround and IRQ-mask readbacks precede
profile activation and remain checked at emission/publication boundaries.

An absent optional record can be installed after legacy packet preparation;
the same native owner loads it before HT association. A retained grant is
never replaced after revocation. Missing/invalid qualification permits legacy
fallback only before any new live HT/EDCA program. A partial new program,
authority loss or ambiguous receipt closes the owner and retains DMA.

Driver-owned shared `LocalHt` facts admit the HT membership selector only
through actual observed HT Capability/Operation and driver-owned WMM
Parameter facts. The association request carries generated HT/WMM bytes;
caller PHY/WMM IEs remain rejected. The actual successful response must fully
validate/narrow HT primary/operation/basic MCS and WMM BE before queue/profile
commit. Secondary channel, BE ACM, U-APSD, unrepresentable CW and nonzero BE
TXOP are refused. Queue0 programs and
reads back source AIFS/CW/zero-TXOP fields; other queues remain parked.

All three nonzero HT protection modes and actual ERP Use_Protection can
use native RTS/CTS. The opaque driver profile combines the actual offer and
successful response; protection required by either cannot disappear because
the other omits it. ERP is singleton, exactly one byte, with reserved bits
clear. The bounded first profile requires a negotiated CCK basic control
rate for protected exchanges, retaining long preambles for non-ERP members.
Every HT DATA descriptor sets AR_RTSEnable and its enabled rate series'
AR_RTSCTSQual with the actual packet duration and negotiated control-rate
code. Hardware forms the RTS/CTS NAV; no fabricated software exchange or
simultaneous CTS-only flag is used. Actual RTS exhaustion is failed DATA,
never an authenticated success. Native SIFS/slot/ACK/CTS/microsecond timing
and immutable descriptors remain checked at capture and receipt boundaries.

Later complete native beacons/probe responses from the current AP can add
protection conservatively; it stays required until terminal association
teardown. Foreign peers cannot change this profile. A native descriptor
already owned by hardware remains immutable through a beacon update; only
later submissions use the updated protection. An incompatible current PHY,
BE contention, malformed bound advertisement or unsupported timing program
closes the owner and retains DMA. Beacon updates never widen the original
response-bound MCS/coding profile or independently reopen a controlled port.

HT DATA forms the original26-byte BE/TID0 QoS header **before** software
CCMP. The descriptor uses hardware rate0x80..0x87, native long-GI HT duration,
one chain, no width/GI/TX-STBC/aggregation/crypto offload and a bounded fixed
selected MCS series. Legacy management/EAPOL/ADDBA responses retain actual
negotiated basic rates. Native DMA inserts exactly two transport bytes after
the original QoS header; BufferLen includes them while FrameLen/FCS and
duration exclude them. Immutable original and DMA bytes are retained and
checked through terminal TxDone, ACK and queue-idle proof.

RX validates the actual HT rate, width/GI/STBC/status, complete one-buffer
extent and original ciphertext before removing only native header padding
and four FCS bytes. AR9002 RX status3 bit3 reports STBC; it is accepted only
for MCS0..7 with the source-bound and response-bound RX_STBC1 profile.
Legacy rates cannot carry STBC metadata. SGI20, extra streams, split buffers,
A-MPDU flags outside §3.2 and
delimiter errors remain rejected before CCMP/PN. The existing4092-byte RX
allocation holds the whole3839-byte A-MSDU plus header, pad, CCMP and FCS.
The complete aggregate is authenticated once before atomic bounded subframe
decoding/PN commit, with current PTK/GTK identity and all16 TID replay
windows. Open aggregates require the protected bit clear and the same native
peer/header/controlled-port bounds. No subframe supplies EAPOL/control or an
unauthenticated prefix. Native Category3 immediate ADDBA requests receive
an exact status37 decline through actual legacy DMA/ACK/idle receipts, or
status38 for the delayed policy or a buffer over64, as in
`__ieee80211_start_rx_ba_session`;
enqueue alone creates no delivered response or BA agreement.

Native capture records receive-time data admission. Ciphertext seen before
the initial M4 cannot acquire authorization from a later receipt and does not
advance PN: opening the port and close retire decoded/queued data and the
receive epoch. A later key exchange drops nothing received, as in mac80211:
frames read before and during it wait for the reply and are delivered behind it,
Block Ack sessions and their buffers stay (`ieee80211_pairwise_rekey` with
software crypto), a frame under a replaced key fails its MIC, and the stack may
queue frames to send meanwhile. Only the sender's repeats under the old key end.
Current source/policy/epoch checks gate IPC allocation/publication and
each unlocked stack callback. Initial authorization precedes carrier; an
established rekey preserves physical carrier. Ordinary pending TX
credit does not close receive authorization. All radio/state/ring/publication
locks are released before actual stack callbacks. The IRQ-masked1ms service,
NULL tail/buf_hold and published mapping retention remain unchanged.
Fresh RX continues while an ordinary native DATA TX owns its descriptor;
ADDBA replies wait for that credit, and so does the reply of an actual EAPOL
rekey, which holds receive until it is out.
Open QoS DATA has independent TID sequence counters, including wrap;
management/ADDBA replies do not consume them. Secured QoS uses the shared
per-TID sequence owner preserved across key replies.

### 3.2 Optional native recipient block acknowledgment

`Ath9k::rx_ba_qualification_request()` derives a second factual request from
the same retained HT owner. The external
`ath9k/ar9285-rxba-v1-<MAC hex>.bin` signed `N85B` record binds the exact
`N85H` request **and complete signed-body digest**, actual board identity,
RX BAR filter, original-MPDU reorder, native PPDU/ADDBA/DELBA/timer recipe,
and the same20MHz/one-chain/long-GI bounds. No asset or measurements are
checked in. Missing/invalid optional BA qualification retains the actual
status37 decline. Once a valid source is retained it cannot be replaced
after revocation. Software allocations precede the first new live program;
the source `COMP_BAR` RX filter changes from0x17 to0x417 with exact readback,
and every later native operation/publication invokes current source/policy.

The96-byte little-endian v1 body contains `N85B`, version:u16=1,
header length:u16=96, total length:u32=96; vendor/device:u16 at12;
request identity[32] at16; MAC[6] at48; primary1/width20/chain1/whole-A-MSDU
flag1 at54; measured global conducted response/transient maximum:i16
half-dBm at58; maximum window:u8 in1..64 at60; reserved0 at61; signed
EIRP ceiling:i16 half-dBm at62; reserved[32]=0 at64. The measured maximum
plus the retained HT antenna bound must fit both signed ceilings and every
current overlapping host rule. All calibration/legacy/HT and static-envelope
requirements of `N85H` remain independently required.

Linux `ath9k/main.c::ath9k_ampdu_action` performs no RX_START/RX_STOP
hardware programming; host BA state is therefore explicit. Linux `recv.c`
also documents MAC block acknowledgments as frames enter the FIFO/host.
**A software decline or discarded aggregate does not prove absence of an
automatic hardware BA emission.** The `N85H` all-response maximum must cover
automatic responses even to unsolicited traffic; `N85B` additionally binds
the negotiated/BAR-filter/DELBA continuation. The existing NULL tail and
delayed descriptor reuse are preserved, never self-linked to fake capacity.

An actual bound immediate ADDBA request supplies dialog/TID/window/SSN and
TU inactivity; elements may follow, and Retry, PwrMgt and MoreData are ignored.
A request with the dialog token of the live session or of the proposal only gets
its answer again, or status37 if its timeout differs. Another token replaces the
session. A frame older than the SSN passes until the session has seen one of its
own. A BlockAckReq or a Block Ack policy frame for a TID without a session gets
one DELBA, reason38, until a session starts (`unexpected_agg`).
Requests above the HT64-MPDU maximum are declined; window0
uses the qualified default and a smaller measured maximum narrows the actual
response. No invented initial sequence is used. An exact native response
ACK plus queue idle and a fresh RX-idle fence precede activation. A pending
proposal can stage at most64 opaque originals against its explicit SSN and
captured receive epoch, only after the proposal and while the controlled port
was already open. Neither crypto/PN nor delivery occurs before the positive
receipt; a DELBA of the peer, source loss, failure and cancellation discard the
stage. Pre-M4 and pre-proposal captures are never staged. This
preserves a legitimate first burst queued before the1ms worker sees TX ACK.
A later fragment ends the proposal, as it ends a session: what was staged is
delivered in order, what follows is appended to it, and the DELBA goes out behind
the response. A request for another TID while a proposal is pending is declined.

Sixteen heap-backed TID owners hold at most64 complete original MPDUs each.
Twelve-bit half-range comparison handles wrap, duplicates, old frames,
bounded future-window movement and native compressed single-TID BAR.
Only ordered original MPDUs enter CCMP/PN/A-MSDU admission. Native AR9002
rate/width/GI/STBC/error status is validated on every descriptor, consistent
with Linux's per-MPDU preprocessing. As in `ath_rx_tasklet`, no subframe depends
on another one of its A-MPDU: a CRC error, another coding or a missing first
subframe costs that descriptor alone, since the MAC has acknowledged the others
and the peer will not repeat them. Aggregated data of a TID without a session is
delivered as it came (`ieee80211_rx_reorder_ampdu`, `dont_reorder`). Split
buffers, HT40, SGI20,
extra streams, delimiter errors and unsupported crypto images remain closed.
A whole3839-byte A-MSDU is accepted inside an A-MPDU, whether or not the ADDBA
exchange named it: mac80211 does not check that bit on receive. Normal ACK and
unicast BlockAck policy use the original header.
Multicast normal-ACK GTK traffic retains the existing independent path.

Native progress/idle drives100ms reorder-hole release. Nonzero inactivity is
exactly `timeout * 1024us`; valid current-TID data and BAR refresh activity.
Expiry drops the session/buffered originals and queues a recipient DELBA
(initiator0, reason39). Its actual legacy native descriptor, ACK, queue idle
and RX idle retire the teardown ticket before replacement. Timers are serviced
by the existing 1ms worker rather than a claimed IRQ path. Current policy,
power/readbacks and both signed sources still gate descriptor/copy/doorbell,
receipt and final publication. Pending key replies take priority; CPU teardown
ownership survives the held reply without authorizing DATA. Incoming peer
DELBA, peer loss and terminal close retire opaque ownership; key replies do not.
A DELBA goes out after the frames that were read before it are delivered.
No timer, Drop or cancellation implicitly delivers buffered data.

This recipient continuation creates no TX BA or native TX A-MPDU; §3.3
provides that separate measured sender owner. No delayed BA,
multi-TID BAR, hardware-decap or extra QoS AC
profile is inferred. Original/decoded receive queues remain bounded to256;
resource failure closes the owner and retains native mappings.

#### Receive steps and queue bounds

Every step hands up what it decoded, whether or not the ring is empty. Linux
`recv.c::ath_rx_tasklet` passes each frame to mac80211 as it reads it and has no
queue of its own.

| Bound | Value | At the bound |
|---|---|---|
| Ring entries per step | 32 | the rest waits for the next step |
| `incoming` | 64 | later frames stay in the ring |
| `incoming`, reorder releases included | 256 | the newest frames are dropped |
| `received` | 256 | `incoming` waits; room for a whole A-MSDU is kept |
| Frames staged behind an ADDBA response | 64 | the newest frames are dropped |
| ADDBA answers behind a power-save receipt | 8 | further requests get no answer; the peer repeats them |

No queue at its bound closes the link: the peer controls how much arrives.
Leaving frames in the ring stops only the queueing; TX completions are still
read, so a reply in flight finishes. Reorder timers wait while `incoming` holds
64 frames, and one pass over the TIDs stops after it released 64. When a step
leaves input behind, it raises the worker's own wake signal, because no
interrupt will; the worker then lets other tasks run before its next step.

The worker and a socket wait that pumps receive can run on two CPUs. One caller
at a time takes a batch and delivers it, so frames reach the stack in order; a
second caller returns at once. The worker instead waits for the end of the
delivery, off the radio, because an uplink frame that the stack sends from the
delivery fails while the radio is locked. If another CPU uses the radio during a
delivery, for example to send, the rest of the batch waits: the next pass
delivers it before it runs a step.

#### Frames without an ACK

As in `ieee80211_tx_status_ext`, a lost ACK never closes an open link.

| Frame | Without an ACK |
|---|---|
| ADDBA response, DELBA, key reply | counts as sent; the peer repeats what it needs an answer to |
| ADDBA request | counts as sent; no response within100ms ends in a DELBA (reason37) and single frames |
| BAR | data goes on; the BAR is sent again after the next acknowledged frame of the TID |
| Null, PM=1 | the station stays awake and sends data; another notice after10ms |
| Null, PM=0 | counts as sent; every later frame has PM=0 |
| PS-Poll | repeated, within the8 polls of a beacon |

An acknowledged PS-Poll that brings no data within1024TU ends the wait. The TIM of
the next beacon decides whether to poll again.

Fragments of data frames are put together, by `Security` on a protected link and
by its shared `Reassembly` on an open one. The first fragment keeps its place in
a session. A later one ends the session with a DELBA, reason 38, and is lost, so
the next fragmented frame passes (`ieee80211_rx_reorder_ampdu`).

A unicast frame with the Retry bit and the sequence control of the peer's last
one with its TID is a repeat and is dropped before anything looks at it
(`narf_wireless::reorder::Repeats`, mac80211 `ieee80211_rx_h_check_dup`).

A peer DELBA ends the session when it is read. What the reorder buffer released
before it is still delivered; what the buffer still holds is discarded, as in
mac80211.

The RX-idle fence of a key reply, a Block Ack receipt and of the link opening is
met by an idle ring or by a step that read all 32 entries. The legacy ring holds
8 buffers. The EDMA FIFOs hold 4 (high priority) and 8 (low), and `receive`
starts with each in turn, so 16 of the 32 reads belong to either. Such a step has
read everything that was there when the receipt came. Steady traffic may never
leave the ring idle. A power-save receipt also waits until the frames read up to
that point are processed, but not for later ones. ADDBA responses held back for
that receipt go out after it, one at a time.

Limit: power-save entry and periodic calibration still need an idle ring, and so
does uplink data while power save is on. A noise measurement that finished in the
meantime counts, however late the ring gets idle.

Tests: `smoke_ar9285_busy_receive_ring_delivers_every_step`,
`smoke_ar9285_busy_receive_ring_joins_without_an_idle_ring`,
`smoke_ar9285_two_receive_callers_deliver_in_order`,
`smoke_ar9285_worker_waits_for_another_receive_caller`,
`smoke_ar9285_receive_batch_waits_for_a_radio_in_use`,
`smoke_ar9285_rx_ba_busy_ring_waits_for_the_response_in_flight`,
`smoke_ar9285_rx_ba_busy_queue_commits_the_power_save_receipt`,
`smoke_ar9285_rx_ba_busy_queue_sends_answers_after_the_power_save_receipt`,
`smoke_ar9285_periodic_noise_measurement_counts_after_long_traffic`,
`smoke_ar9285_rx_ba_full_stage_drops_the_newest_and_keeps_the_link`,
`smoke_ar9285_rx_ba_timers_of_many_tids_release_in_steps`,
`smoke_ar9285_rx_ba_delba_keeps_the_frames_ahead_of_it` and
`smoke_ar9285_small_amsdu_subframes_are_delivered_in_steps`. The EDMA packet test
covers the turns of the two FIFOs.

### 3.3 Optional measured two-MPDU sender BA/A-MPDU

`Ath9k::tx_ba_qualification_request()` returns factual `identity`, `mac`
and external `filename`, without granting emission or an agreement. The
distinct `ath9k/ar9285-txba-v1-<twelve lowercase MAC hex digits>.bin` is
required before initial sender authorization. No asset, signature or measured
RF value is supplied by this implementation. Its request hashes the exact
`N85H` request and signed-body digest, chip/calibration/power/antenna facts,
the two-original descriptor/delimiter/duration recipe, control/retry/BAR/DELBA
proofs and full static envelope, including automatic responses. Neither
`N85H` nor recipient `N85B` alone authorizes this transmission train.

The signed little-endian96-byte v1 body has: `N85T`, version:u16=1,
header:u16=96, length:u32=96 at0; vendor:u16=0x168c/device:u16=0x002b at12;
exact request identity[32] at16; MAC[6] at48; primary1/width20/chain1/member
count2 at54; measured all-train conducted peak:i16 half-dBm at58; maximum
window:u8=4..64 at60; software retry bound:u8=3 at61; board ceiling:i16
half-dBm at62; reserved[32]=0 at64. The peak plus the base antenna bound
must fit this ceiling, the base ceiling and every current overlapping host
rule. Both immutable source caps and current native power/timing/PCI/RF-silent
proof remain required. Missing qualification keeps ordinary unaggregated HT;
revocation after binding is terminal rather than a quiet profile fallback.

One sender agreement owns BE/TID0. The driver freezes its producer and reads
the actual next shared QoS sequence, or the independent Open counter, for
its genuine ADDBA SSN. A fresh nonzero dialog, native request ACK/queue-idle
and RX-idle fence, and a complete bound AP response precede activation.
Foreign/partial/wrong-dialog/TID/policy/window responses create no session.
Declines retain single-MPDU HT. An accepted window below4 receives an actual
initiator DELBA before that fallback. Setup and BAR recovery have bounded
100ms deadlines; nonzero negotiated inactivity is exactly TU*1024us and
produces native sender DELBA(initiator1, reason39). A contradictory control
status closes the owner; a missing ACK does not. No implicit success is inferred from enqueue or Drop.

The existing two retained payload maps and two descriptors form one real
two-MPDU aggregate when two valid IPC packets are already available. A lone
packet remains ordinary normal-ACK and unaggregated; no timer fabricates a
second member. Each original QoS header and separate CCMP PN/ciphertext is
formed before transport pad2. FIRST links to the actual tail; tail links to
NULL. FIRST owns rate/retry/duration, IsAggr|MoreAggr, aggregate length and
padding delimiters; LAST has IsAggr with zero rate/retry/duration words.
On-air lengths include each FCS and delimiter, preceding-member alignment
and actual padding, excluding DMA pad2 and final-member padding. Linux's
256-byte minimum and conservative AP density bind padding; AR9285 retains
ent_mode0 and has no later-silicon OTP first60-delimiter quirk. The current
bound is two original frames<=1550 bytes each,4095 aggregate air bytes and
4ms HT PPDU, with actual offer/response factor/density narrowing. LGI20,
chain1 and MCS0..7 remain enforced; no SGI20/TX STBC/LDPC is inferred.

Only actual tail TxDone plus queue idle releases either DMA map. Both
original padded payloads and immutable descriptors are checked first.
Actual BAflag, returned TID/SSN and64-bit bitmap prove each acknowledged
original separately; wrong-TID status retries all, following the documented
hardware erratum. TxOK without BA is the source STA deaf/mute failure and
closes the owner. Missing originals get at most three software retries as
normal-ACK single MPDUs, preserving SC/PN/ciphertext and changing only Retry.
Exhaustion retires their CPU retry authority and sends an exact20-byte BAR
to the real next sequence before any new data is admitted.

BAR recovery uses its own native TX descriptor: terminal TxDone, successful
transmission, BAflag, expected TID0, exact returned BA SSN, queue idle and a
fresh RX-idle fence. Linux `ar9002_hw_proc_txdesc` parses BA fields for every
completed descriptor; BAR follows the normal TX-status path. No solicited BA
is assumed to appear as RAW RX under COMP_BAR. No CONTROL/COMP_BA filter is
invented; the existing0x17/recipient0x417 filters remain unchanged. Missing or
wrong native BAR proof leaves the window closed. Physical qualification must
confirm these actual BAR status fields on the target AR9285.

Key replies retire software retry authority and force current-epoch BAR
recovery while preserving the actual MAC agreement and in-flight DMA owner.
Late pair/retry/control receipts cannot authorize a successor epoch. Current
shared `Security::port_open`, including intentional old-key WaitM3 operation,
remains authoritative independently of physical carrier. Peer DELBA, close,
cancel, source loss and uncertain tail never recycle published storage or
fabricate bitmap/delivery. Open/WPA2 native fixtures consume genuine action,
two-map DATA, partial retry and BAR descriptor traffic, including real kernel
DHCP/IP bursts and coexistence with the separately qualified recipient BA.
These ten cases pass on x86_64 and aarch64. Physical N85T/BAR qualification
remains open.

### 3.4 Optional measured four-AC EDCA and eight-TID scheduling

`Ath9k::qos_qualification_request()` returns factual `identity`, `mac` and
external `filename` (`ath9k/ar9285-qos-v1-<twelve lowercase MAC hex
digits>.bin`) derived from the retained `N85H` grant; it grants nothing and
no asset or measurement is checked in. The request hashes the exact `N85H`
identity and signed-body digest, the classification/downgrade rules, the
QCU/DCU recipe, the single-in-flight host scheduler and the full static
envelope including every AC's contention, retry and automatic-response peak.

The little-endian 96-byte v1 body has `N85Q`, version:u16=1, header:u16=96,
length:u32=96 at 0; vendor:u16=0x168c/device:u16=0x002b at 12; request
identity[32] at 16; MAC[6] at 48; primary1/width20/chain1/AC count4 at 54;
measured all-AC conducted peak:i16 half-dBm at 58; TID count:u8=8 at 60;
starvation bound:u8=8 at 61; board ceiling:i16 half-dBm at 62; reserved[32]=0
at 64. The peak plus the base antenna bound must fit this ceiling, the base
ceiling and every current overlapping host rule at every native access
(`qos::Grant::invoke` nests inside the `N85H`/BA invocations).

Linux behaviour followed:

- Classification: `net/wireless/util.c::cfg80211_classify8021d` (RFC 8325
  DSCP table, IPv6 traffic class, MPLS TC, 802.21 = 7; no QoS Map/VLAN input
  exists natively) and `net/mac80211/wme.c::ieee80211_downgrade_queue`
  (ACM-marked ACs step VO->VI->BE->BK without an admitted TSPEC).
- Queues: `init.c::ath9k_init_queues` sets up one DATA QCU per AC and
  `hw.c::ath9k_hw_init_queues` writes `AR_DQCUMASK(q) = 1 << q`;
  `main.c::ath9k_conf_tx` -> `xmit.c::ath_txq_update` ->
  `mac.c::ath9k_hw_resettxqueue` programs `AR_DLCL_IFS` (CWmin/CWmax/AIFS),
  `AR_DRETRY_LIMIT`, `AR_QMISC` (DCU early termination) and `AR_DMISC`
  (CW backoff, frag wait, threshold 2) from the AP's WMM parameters.
  NARF keeps BE on its original QCU0 owner, uses Linux's VI=1 and BK=3
  indices and places VO on the free QCU2. Retry limits match queue0.
  `AR_DCHNTIME` stays 0: Linux programs `txop * 32` us, but each NARF QCU
  holds one MPDU per access, which stays within any advertised TXOP limit.
- Scheduling: Linux `xmit.c::ath_tx_queue_tid`/`ath_txq_schedule` keep
  per-TID software queues drained per hardware queue and let the DCUs
  contend. The NARF owner keeps exactly one native PPDU in flight across all
  QCUs (the existing terminal TxDone + queue-idle proof), so the host
  `qos::Scheduler` serves the highest backlogged AC (VO, VI, BE, BK), serves
  any AC passed over 8 consecutive times first, and alternates the two TIDs of
  an AC. Its total backlog stays within one TID's 16-frame bound, so the IPC
  ring retains backpressure and nothing is dropped. Without the grant every
  frame is TID0 and the scheduler is the original FIFO.

The successful association response must carry a complete WMM Parameter
element: BE keeps the §3.1 rules (no ACM, TXOP 0, no U-APSD) and must equal
the programmed queue0 word; every AC needs AIFSN 2..15 and CWmin<=CWmax<=1023.
An invalid non-BE AC leaves the qualified BE-only owner unchanged (no queue
is programmed). `Packet::enable_qos` programs QCU1..3, opens IMR_S0/S1
TXDESC/TXEOL for QCU0..3 when MSI is armed and reads every data DCU back;
the same readback gates each later transmit. A later beacon whose WMM
parameters differ closes the owner, as BE changes already did.

Open QoS DATA uses the existing independent per-TID sequence counters;
secured QoS uses the shared per-TID sequence owner, and the QoS control TID
is the classified user priority. The two-MPDU sender BA (§3.3) still owns
BE/TID0 only: the interface pairs only TID0 frames and `send_pair` refuses any
other TID. Management, EAPOL, BA control and BAR stay on queue0.
Teardown is the §4 stop proof, which already aborts and polls all ten QCUs;
a frame held on QCU2 is reclaimed and a wedged DCU pins every mapping.
Covered by `smoke_ar9285_qos_classify_downgrade_and_scheduler_order`,
`smoke_ar9285_qos_signed_contract_and_missing_source_keeps_be_queue0`,
`smoke_ar9285_qos_native_four_ac_program_tids_and_queues` and
`smoke_ar9285_qos_teardown_revocation_and_invalid_ac_fallback`, which pass
in the `drivers/wireless/ath9k` kernel-test scope on x86_64 and aarch64.
Physical N85Q qualification and over-air EDCA behaviour are unmeasured.

The former reset-only `Ath9k::new` constructor is removed. Construction
goes through the PCI authority and identification path. Successful probe
records hardware identity and then programs Linux's AR9285 2GHz HT20
mode/gain/common tables (655 writes), ordered PLL/analog shift setup and RF
synth reference registers with bounded responsive settling delays. All
four gain-table combinations use the actual factory TXGAIN and SYNTH9
selection. This inactive preparation alone does not authorize a WLAN.
The modal stage programs switch controls, IQ coefficients, RX attenuation
and margins, EEPROM antenna-diversity controls, versioned OB/DB analog
fields, settling/ADC/XPA/RX timing, CCA thresholds and baseband power scale.
Analog updates use bounded settling delays. Dynamic diversity combining
is not enabled by the current reference-channel probe.
The detector stage selects the factory PD gains, interpolates frequency-pier
power/VPD intercepts, and programs the gain boundaries and all 128 PDADC
entries. The complete bounded calibration plan is validated before its first
register write; EEPROM versions before minor 2 retain the hardware overlap
source.
The rate stage interpolates the three factory target-power pier tables,
applies the exact factory CCK/OFDM/HT20 CTL edge rules and antenna-gain
reduction, and programs the six rate-power words with the AR5416 table
offset. World SKUs take the minimum across matching regulatory groups.
The PCI probe passes a zero-dBm ceiling and keeps per-packet TPC disabled;
this inactive reference preparation grants no transmit permission. Values
are planned and validated before any rate-register write, and antenna
reduction saturates rather than wrapping an unsigned zero ceiling upward.
The pure immutable factory-domain resolver/table is shared with ath10k;
no firmware transport or runtime driver is used to resolve EEPROM identity.

The retained live continuation applies Linux's selected SerDes/PCIe wake
sequence, activates only the prepared PHY, waits for synth settling, and runs
AGC/filter/carrier-leakage calibration with its gain-table retry, normal-board
PA calibration (high-power boards use Linux's skip), initial noise-floor
load/measurement and single-sample IQ correction. Every wait is bounded and
uses the async timer bridge with no IRQ-disabling guard across await. Hardware
self-clearing completion precedes report publication; an invalid measurement
is rejected rather than qualifying stale factory IQ values. A legitimate
full-width correlation of -1 is distinguished from removal through an
immutable current silicon-identity read. Error/drop records failure without
MMIO cleanup. The same `Arc<Mutex<Ath9k>>` and factory image survive it.

Native register reads and writes validate complete aligned BAR extents and
execute inside `Cap::invoke`; revoked reads return all ones, revoked writes
are refused, and preparation cannot report success after authority loss.
Initial parking and the calibration's PCI parking read also execute inside
current capability invocation, including the actual configuration accesses.

### 3.5 Exact-channel cold generations and signed v2 records

`WirelessNetIface::get_wireless_info` advertises the checked EEPROM/CTL
channel mask intersected with current host permission. The admitted channel
set is1–13 (2412–2472MHz), full-rate20. Japan's CCK-only channel14 is not
advertised or accepted. `set_config` with a new channel and no power override
requests a complete cold reset; it does not preserve association. A current
Open generation may be deliberately retired; transitional MLME generations
are Busy. Same-channel configuration retains the existing no-op behavior.

Retirement withdraws the exact interface, closes its publication token,
clears carrier/queued packets/capture, fails keys and retires recipient/sender
BA, and requires the actual all-QCU/RX DMA stop proof before a successor
exists. Failure pins the owner and starts no replacement. The same physical
function is power-on/warm-reset, EEPROM and silicon identity are re-read and
must match, and full INI/modal/detector/CTL/rate/PA/NF/IQ preparation repeats
for the target primary. Only a fresh successful frequency-bound calibration
report can create new Packet/Radio/Device objects. The netdev itself
survives (Linux keeps the `net_device` across `ath_reset`): the successor
generation attaches to the same `interface::Netdev` under the same name,
ifindex, MAC and Narf-Rings. The stale-publisher guard is the netdev's
`Seat` token: every attach/detach advances it and a generation addresses the
name (carrier, disconnect event, ring clear, RX delivery, TX admission) only
while its token is current, with carrier publication and the advance
serialized, so no late old publication reaches the successor. Old
Arc/cache/key/BA authorities never reopen; association is not preserved.

`channels` owns the queued physical operation independently of public waiter
lifetimes. A driver worker owns hardware timer wakeups; dropping the caller
cannot strand a partially retired/calibrating generation. Requests bind the
requester's physical generation and are rechecked after the complete-control
mutex is acquired. Concurrent different targets or old generations cannot
retune the successor. Reset, initialize and suspend share that control mutex.
Recovery and resume retain the selected primary and repeat full retirement.

Multi-channel passive or active scans drive actual fresh generations for
each requested channel and restore the original primary by another complete
reset on success. Results identify the actual RX owner frequency. Copied
result IEs are presentation data only; they cannot authorize association.
A join to another channel retunes, performs fresh directed native discovery
and then authenticates with that new generation's BSS/security facts.
Associated scans return Busy. Failure/cancellation closes any active scan
owner; a committed driver-owned cold transition continues to a valid passive
successor or terminal error. It never reopens the old owner or promises RF
restoration after a failed/cancelled scan.

`N85H/N85B/N85T/N85Q` v1 recipes, request hashes, filenames and channel1
bodies are retained unchanged. Other primaries require distinct v2 request
prefixes/filenames and version2/channel fields. Requests bind the actual
per-channel calibration and rate table; every capability invocation constrains
the entire selected20MHz span. Full format and qualification requirements
are in [ar9285-channels.md](ar9285-channels.md). No measured board data is
provided or inferred. Legacy admission retains factory/CTL, current policy,
RF-silent, PCI capability and native DMA/copy gates; new per-channel accesses
also read back the actual synth/mode and all seven installed power registers
inside the current device invocation.

Six native cases in `interface_channel_tests.rs` exercise actual reset/EEPROM,
PHY and calibration code before real MAC/Packet/Radio/Device composition,
Open/WPA2 IP, all13 selected primaries, v1/v2 boundaries and foreign records,
fresh discovery, multi-channel active/passive scan and RF restore, stale
owner rejection and wedged DMA/policy preflight. They pass on x86_64 and
aarch64 and supply no physical EEPROM/RF/interoperability acceptance.

### 3.6 Optional measured full20/40 and directional SGI40

`Ath9k::ht40_qualification_request(secondary)` exposes factual identity, MAC
and external filename for one exact primary/secondary pair. It requires the
actual current nominal20 calibration and H1/2 grant, complete EEPROM,
AR9285 revision2, chain1/1 and both HT disable flags clear. AR2427 stays
legacy-only. `BasebandPrepared::width_mhz()` and `secondary_channel()` report
actual typed preparation; `reference_frequency` remains the primary, while
the RF synth/detector/delta-slope/spur center is primary±10MHz. Neither a
request nor prepared registers are RF permission.

The signed `N85H` v3 record is a distinct full20/40 static program. It binds
the preceding H1/2 identity and complete payload, exact board image, primary,
secondary/direction, actual primary/extension/center power lookup chain and
all ten installed registers, actual source algorithms, directional SGI40,
full-program peaks and a signer-supplied expected fresh40 calibration digest.
No v1/v2 recipe, filename, field meaning or20-only permission is reinterpreted.
The exact384-byte body and its B/T/Q3 children are specified in
[ar9285-ht40.md](ar9285-ht40.md). No board measurements or signed assets are
provided.

A current wide AP offer triggers H3 preflight before retirement or40
calibration. The entire occupied40MHz span and every overlapping host limit
must admit the fixed nominal budget and measured antenna/peak bounds. The
old-generation DMA proof, reset and identical factory re-read precede40 INI
column3, source modal40 settling, joined extension CCA, real synth/slope/spur,
RF-center detector table, primary20 and extension legacy CTLs plus RF-center
HT40 target/CTL and EEPROM PDADC compensation. All stable writes read back.
Live40 calibration uses the source40 carrier-leakage branch, PA, both
control/extension NF planes, actual even/odd ADC gain/DC and IQ. The actual
receipt must match the signed expected digest before Native/Packet allocation
and publication. Current qualification encloses each async calibration poll.

Missing/invalid H3 retains the preceding20 profile and its admission rules.
A failed or mismatching40 preparation/calibration cannot publish40. Provided
old DMA is reclaimable and current20 policy remains valid, the retained
control worker fully resets and calibrates a new real20 generation. A peer's
successful association response that narrows to20 likewise closes the40
owner before M2, keys, BA or DATA, performs a real20 reset/calibration, then
fresh directed discovery and a forced20 association. It never substitutes a
host width flag for hardware programming or loops back into40. Failed DMA
proof, PCI/source loss or invalid fallback policy leaves terminal ownership.
Ordinary recovery and resume deliberately return to actual20 at the same
primary; a later qualified join may select40 again.

Native first-series TXD width/GI bits and duration use the actual negotiated
mode, including one-stream40 NDBPS and Linux's rounded3.6µs symbol formula.
The two-MPDU owner uses the same width/GI for padding density, airtime limits
and native aggregate duration. Management/ACK/BAR remain the supported20
control program. RX width/GI/STBC are checked before original CCMP/PN,
reordering or delivery: SGI20, wide frames on a20 owner, and unqualified RX
SGI40 are dropped. Later source/peer/readback loss closes the owner; native
RF mode, synth, ten power registers and ADC/IQ remain current at actual
DMA/payload/capture/copy boundaries. Full40 recipient BA, sender BA and QoS
require distinct B/T/Q3 records bound to the complete H3 body and40 span.

The existing cold-generation netdev, association/key/BA/capture loss rules
remain. Scans while associated are Busy. Unassociated off-channel
scans may return a fresh20 generation at the original primary; they do not
promise to restore40 width. Successful joins publish only the actual
successor's link and port. Public HT capability metadata requires a current
HT source; the actual Association Request carries the selected width and
directional GI capabilities.

Six native cases in `interface_ht40_tests.rs` exercise real reset/PHY/
calibration/MAC/Packet/Radio/Device paths, both extension directions, Open and
WPA2 kernel DHCP/IP, all8 MCS/GI modes and two actual DMA maps/tail receipts,
peer20 and bad-receipt real fallback before M2/DATA, full-span policy, power
lookup-center separation, signed/unknown/ignored-write rejection, directional
RX GI, cancellation and revocation after actual copy. They pass on x86_64
and aarch64. No physical RF or interoperability result is claimed.

### 3.7 Optional measured larger sender aggregates

`Ath9k::tx_aggregate_qualification_request()` returns a factual distinct
N85T4 request, with no emission or BA authority. The exact128-byte contract
and Linux source chain are [AR9285 larger TX qualification](ar9285-larger-tx-aggregates.md).
All accepted N85T1/T2/T3 requests,96-byte records and their two-map/4095-air
program remain unchanged. Missing larger qualification keeps that behavior.
The record binds the complete current H1/H2/H3 body and geometry, measured
full-program peak, signed3–8 member maximum and air/window/retry bounds;
current base/source caps, full-span policy and real native readbacks remain
mandatory at publication, completion and copy boundaries.

For v4 only, the TX owner expands to the signed count after all queues are
proven idle, retaining the original ring until the final full DMA stop proof.
Real per-member links, FIRST/MIDDLE/LAST flags, padding and whole-PPDU duration
replace fixed pair arrays. The maximal already-queued BE/TID0 prefix is sized
before reserving any shared QoS sequence or CCMP PN. It fits the signed bound,
peer factor, **half the accepted BAW**, hardware65535-air limit and actual4ms
20/40/GI duration. Current accepted beacons narrow factor/density/GI in step
with the installed packet profile. Unfitting suffixes stay queued; singleton
heads use ordinary normal ACK. No TX A-MSDU or other-TID sender is inferred.

Actual NULL-tail TxDone plus QCU idle and all-member immutable descriptor/
padded-payload proof precede the native64-bit BA bitmap receipt. Every v4 hole
owns at most three immutable original normal-ACK retries, after which a real
BAR to the full chain's end must prove native BA status and fresh RX idle.
Rekey/source/cancel/retune closure preserves DMA until terminal proof and
invalidates every CPU retry and copied-packet authority. Failed DMA stop pins
all original and expanded storage. No association or generation preservation
is inferred.

The eight-member baseline's seven native cases, including real public
IPC/kernel DHCP/IP and fresh actual H3 calibration/40MHz/SGI40 composition,
pass on x86_64 and aarch64. External board measurements/signatures and
physical acceptance remain pending.

### 3.8 Factory field order and complete admitted profile selection

The admitted AR9285 factory-profile matrix is complete. Linux selects
only `eep_4k_ops` for this chip; all four normal/high/XE2 gain-table choices
use actual TXGAIN/SYNTH9. The same-map path handles big-endian EEPROM fields
throughout live PHY/modal/detector/CTL/rate/spur preparation and actual20/40
calibration, alongside ordinary and magic-word-swapped storage. Exact
layout/source facts are [AR9285 factory fields](ar9285-factory-fields.md).

The raw checksum-verified376-byte image, EEPMISC flag and source-hashed bytes
are retained unchanged. Private factual word/dword readers honor field byte
order at each multibyte consumer; MAC/U8 tables, derived PDADC packing, air
headers and signed body byte order keep their independent meanings. Existing
LE writes and all H/B/T/Q qualification formats/request recipes remain.
Foreign LE bodies cannot qualify a raw BE identity. Current calibration,
power/policy/source/readback and terminal packet/copy/key/BA/DMA controls apply
through the same real owner. No new generic board profile or chip is inferred.
Five native cases pass on x86_64 and aarch64; physical acceptance remains
pending.

### 3.9 Optional source-qualified station NETWORK_SLEEP

`Ath9k::power_save_qualification_request()` returns the factual optional
N85S1 source identity/MAC/filename for the exact current H1/2/3 body and
20/40 geometry. The existing `WirelessNetIface::power_save_default` and
`set_power_save` methods serve the real nl80211 setting. SET owns desired
configuration; actual PM notice, ACK/queue/RX-idle receipt, timer program and
RTC transition finish in the retained Radio continuation. Default awake and
unsupported-without-S behavior preserve existing deployments.

The admitted AR9285 program covers PM1/PM0 non-QoS plaintext
Null, actual short PS-Poll descriptor/AID, current-beacon TIM/DTIM/CAB/MoreData,
manual TIM_TIMER/MSI-or-polled wake, source-literal timers and bounded actual
AWAKE/NETWORK_SLEEP readbacks. Shared DATA crypto is unchanged: controls
consume no PN; ordinary original DATA/security PM mutation preserves exact
native and shared reply ownership. A bounded, epoch-cleared unpublished BA
reply continuation drains RX behind a held PS receipt; BA activation still
requires its own real native ACK/idle proof. Re-enable needs a fresh beacon. Fresh
source and PCI invocations enclose every actual native wake/access/copy;
SHUTDOWN never fabricates live association preservation. Ambiguous hardware
or authority loss closes the owner and retains unproven DMA. Complete signed
full-program/multidimensional qualification is required; no physical board
measurements or signed asset is supplied. The separate idle_FULL_SLEEP and
periodic-calibration operations are not authorized by S.

The exact format, source references, controls, hardware ownership and pending
acceptance are [AR9285 station power save](ar9285-station-power-save.md).
Eight native cases pass on x86_64 and aarch64; physical acceptance remains
pending.

### 3.10 Optional measured periodic calibration and ANI

`Ath9k::periodic_calibration_request()` exposes factual N85P1 request metadata
for the current retained H owner. The distinct160-byte full-program contract
and exact layout are in [ar9285-periodic-calibration.md](ar9285-periodic-calibration.md).
No production measurements are supplied. Absence leaves every accepted
static H/B/T/Q/S program unchanged; a provisioned current P profile binds
automatically at a quiet associated station boundary.

The actual native owner retains original H1/H2/H3 identity and calibration
receipts while a separate current live receipt tracks actual IQ/ADC/PA/NF/ANI.
Source20 IQ and40 ADCgain/DC/IQ measurement,30s PA/NF,20min reset-valid,
actual MIB/listen/PHY-error ANI and current-peer RSSI are implemented. Host
writes require original ticket and RX-idle ownership, actual all-QCU idle,
RXabort/state0 and readback. Bounded hardware measurement allows traffic
under unchanged prior coefficients; a partial host mutation never escapes
normal Radio polling. Every original key/PN/SC/BA/capture owner survives.

Current P global peak intersects original H, every installed B/T/Q ceiling
and all overlapping full-span host rules. Original initial coefficient
checks are replaced only by the actual current P live receipt; all factory,
geometry/center/power/chain/RF-silent/PCI/current-source checks remain.
Failure closes CPU admission and independently attempts BME-off; unproved
DMA stays pinned. P1 requires actual AWAKE and rejects S1 composition without
reinterpreting its bytes. Existing suspend retires this generation.

Six native cases, including actual fresh40/full-reset factory composition,
native eight-original delivery and kernel DHCP, pass on x86_64 and aarch64.
Physical qualification remains pending.

### 3.11 Counted D0 idle FULL_SLEEP and retained cold wake

The family controller exposes `set_idle_full_sleep(bool) ->
Result<IdlePowerStatus, IdlePowerError>`, `idle_full_sleep_status() ->
Option<IdlePowerStatus>` and `acquire_idle_wake() ->
Result<IdleWakeGuard, IdlePowerError>`. These operate on the original retained
controller; station NETWORK_SLEEP, operator IFF_UP/DOWN and system S3 retain
their separate meanings. The admitted baseline accepts idle only on a current
published Passive, unassociated generation with no MLME/security/control or
native/software original pending. Counted external users and accepted queued
initialize/reset/retune work return Busy before idle can be admitted.

Each actual station holds a counted idle guard throughout its native lifetime.
The retained worker withdraws its exact public interface/copies/IPC, requires
the same complete all-ten-QCU/RX/IRQ/BME-off terminal retirement, then releases
that guard and owns Linux's100ms delay. A completed retained RX tail remains
mapped until terminal stop. Missing stop proof pins the owner, count and DMA;
no successor or clock-off is allowed. Dropping a public waiter cannot cancel
this worker. Leaving idle cancels the delay and continues that original owner.
Actual current-capability D0 entry proves RXabort/state0 and IRQ/queue/BMEoff,
uses the source STA_ID1/RTC/reset sequence and requires RTC_SHUTDOWN1.

Wake performs a fresh complete actual20 cold generation at the retained primary,
including identical raw factory/identity, INI/PLL/RF, current factory/host plan,
analog calibration, complete MAC/key-cache preparation and native reports before
the fresh generation attaches to the same netdev (name and ifindex unchanged,
§`interface::Netdev`). Keys, association, PN/replay, BA, copies and old endpoints
do not survive. A40 predecessor cannot lend its center/report to a20 successor.
Existing H/B/T/Q/S/P formats and qualification recipes are unchanged; no clock
off happens under a live P1 always-awake or S1 packet owner. Physical board
measurements, power and wake acceptance remain external and pending.

Status distinguishes desired idle, phase, counted users and physical generation.
`Operational` means not parked, including provisioning before publication or
independent S1 doze; it grants no calibration or IO authority. `Asleep` requires
completed physical entry. A public wake-use return additionally requires a
Running packet and current source/PCI/actual awake admission. Its guard prevents
idle FULL_SLEEP and grants no register/key/DMA access. System suspend fences
new users and refuses extra live guards; resume cold-restores actual20. Remove
permanently closes the original idle owner, and the terminal supervisor never
resurrects an intentionally parked owner.

Production driver (mac80211 `IEEE80211_CONF_IDLE` → `main.c::ath9k_config`):
the original controller's supervisor (`ath9k.rs::supervise`) calls
`idle::enter_when_idle` every tick; it requests idle (`set(true)`) only when
`idle::idle_wanted` holds — the published generation is `idle_admissible`
(Passive, unassociated, nothing pending), the netdev ran no
scan/connect/configuration request within `IDLE_GRACE_NS` (5 s) and has none
in flight (`interface::quiet_for`), the owner is Operational and not already
desired, and no counted use beyond the station pin is held. The grace is a
deliberate deviation from mac80211's immediate idle: leaving idle here is a
full cold generation reset, so a scan then connect must not pay it twice.
Every netdev control request (`scan`, `associate`, `set_config`) first runs
the netdev's activity hook, `idle::activity`: an awake owner just counts a use
held for the request (so idle cannot be admitted under it); a desired, armed
or asleep owner cancels the delay or cold-wakes (`wake_use`, Linux's "the
chip needs a reset to properly wake up from full sleep") before the request
waits for the attached generation. Only the AR9285 original controller has an
idle owner; the hook is a no-op for the other ath9k owners.

The source contract and pinned Linux call chain are
[AR9285 D0 idle FULL_SLEEP](ar9285-idle-full-sleep.md). Seven native cases
cover real Device/Radio/Packet/DMA, all-queue/RX retirement, current
physical sleep/readback negatives, counted control/association refusal,
cancelled delay, fresh Open/WPA2/kernel DHCP and full40-above/below to actual20.
`smoke_ath9k_idle_policy_and_activity_leave_idle` covers the production
predicate and the leave-idle use count, and
`smoke_ath9k_netdev_activity_leaves_idle_into_same_netdev` scan/connect on an
idle (detached) netdev waking into a generation under the same name/ifindex.
They compose the production lifetime helpers with complete model cold-reset
primitives; they do not instantiate the singleton native PCI controller.
They pass on x86_64; aarch64 execution and physical acceptance remain pending.

### 3.12 MCI Bluetooth coexistence (AR9462/AR9565)

The MCI engine (`drivers/wireless/ath9k/src/ath9k/ar9003/mci.rs`, ported from
Linux `drivers/net/wireless/ath/ath9k/ar9003_mci.c` @ `cbbddb6`) and its
btcoex glue (`ar9003/btcoex.rs`, from `btcoex.c`) implement the MCI
message exchange between WLAN and the on-chip BT controller.

Capability: `identify()` reads `AR_ENT_OTP` (`0x40d8`) and
`fill_cap_info` sets `ATH9K_HW_CAP_MCI` (`BIT(15)`) for AR9462/AR9565
unless `AR_ENT_OTP_49GHZ_DISABLE` (`0x00100000`) is set.
`btcoex::mci_is_enabled` is `btcoex_enabled && hw_caps &
ATH9K_HW_CAP_MCI` (`hw.h::ath9k_hw_mci_is_enabled`).

WoW: the owner probe wires the flag — `Wow::new(revision,
mci_enabled)` with `mci_enabled = btcoex::mci_is_enabled(true,
identified.hw_caps)` — so `ath9k_hw_wow_enable` takes the Linux MCI
branches on MCI-capable parts: `AR_RTC_KEEP_AWAKE` (`0x7034`) is
written `0x2` in `enable` and again in the WoW sleep, and
`AR_STA_ID1_PWR_SAV` is skipped while the MCI WLAN power-save state
reader (`ar9003_mci_state(MCI_STATE_GET_WLAN_PS_STATE)`) is absent,
which stays the conservative choice. Coexistence is enabled in this
tree (the same `true` the owner wiring passes to `init_scheme`);
upstream Linux defaults it off (`init.c`: the `btcoex_enable` module
parameter, `0` unless passed `1`), so the enablement default is a
maintainer-visible choice, and the owner-held `Btcoex` becomes the
single source for the operational flag through `MciLink::mci_enabled`.

Scheme: `btcoex::init_scheme` selects NONE when coexistence is
disabled, MCI when the capability is set, 3WIRE otherwise (every AR9003
part satisfies `AR_SREV_9300_20_OR_LATER`, so the AR9280 2WIRE branch is
unreachable). `btcoex::init_mci` installs the Linux defaults, including
the `0x2201` (AR9462) / `0xa4c1` (other) config word, the BT 3.0 default
version, and the WLAN channel map `[0, 0xffffffff, 0xffffffff,
0x7fffffff]`.

Engine: `Mci` owns the 16-slot GPM ring (`[u8; 256]`, no allocation).
`send_message` sends one MCI message (header byte, `len`, timestamp
flag) and waits for `SW_MSG_DONE`; it returns false and queues the GPM
when MCI mode is off or BT sleeps. `handle_interrupt` is the
`ath_mci_intr` bottom half: it walks the GPM ring, dispatching
calibration GPMs to the cal handshake and coex-agent GPMs to the profile
handler, and reports a BT calibration reset request. `get_isr` latches
the raw/RX-message causes and `CONT_STATUS`, returning false on a
dead-card read. `irq::cause` reports `Events.mci` when the async cause
carries the MCI bit (`0x80`, `ATH9K_INT_MCI` `0x200`) while MCI is
enabled; the owner runs `get_isr` plus `handle_interrupt` on its
`RegisterIo` path when it is set.

Live-owner integration: the AR9300 owner holds the shared `MciLink`
(`btcoex::Btcoex` + the 512-byte coherent DMA buffer: 256-byte
schedule table followed by the 256-byte GPM ring, one
`dmam_alloc_coherent` as in `mci.c::ath_mci_setup`), created at probe
(`init_scheme` with coexistence compiled in, `init_mci`, DMA fill with
the reserved pattern, `mci::setup`). The packet engine holds a clone
and reaches the engine only through the link's lock. Linux walks the
GPM ring in the DMA buffer itself; this port keeps the CPU-side ring,
so `mci::sync_gpm_ring` copies between the two at every walk boundary
(pending slots DMA→CPU into recycled slots only; consumed slots cleared
in the DMA buffer so a later walk from slot 0 cannot re-process them).
The `wait_for_gpm` bounded waits (`init_cal_req`'s 50 ms grant wait,
`start_reset`'s 25 ms calibration-done wait) re-sync the DMA ring into
the CPU ring before every poll when the owner passes the DMA buffer in,
so a GPM landing mid-wait is seen instead of timing out (#2027); a wait
run without the buffer still misses mid-wait GPMs until the next sync.
`irq::enable`/`resume` carry the MCI bit in the async-cause mask
(`mac.c::__ath9k_hw_enable_interrupts`); `service_begin` routes
`Events.mci` to `get_isr` + `handle_interrupt`, and a dead-card latch
or a BT calibration request closes the generation (the analogue of
Linux queueing `RESET_TYPE_MCI`). The reset path follows
`hw.c::ath9k_hw_reset`: `start_reset` first (a BT calibration window
skips the reset, retried by the supervisor), `stop_bt` after retiring,
`mci::reset` before calibration, `init_cal_req`/`init_cal_done` around
it, `end_reset` after (a `RecalibrationNeeded` re-arms the TIMING4
gain/DC/IQ-cal bit and retries the generation reset), then the
MCI-branch enable (`bt_stomp` NONE, `enable_mci`), `check_bt` and
`update_wlan_channels` for the target (`allow_all=false`; the `true`
case is "no primary station", which this owner never has). The
supervisor runs `check_bt` on its 500 ms tick; suspend runs
`set_full_sleep`. A failed MCI reset degrades the generation to
no-coexistence (WLAN still comes up); a failed DMA allocation or setup
at probe leaves the engine not-ready. `mci::reset` is never called
without the DMA buffer, so address 0 is never programmed.

Calibration: `init_cal_req` / `init_cal_done` exchange the WLAN
calibration request/done GPMs; `start_reset` grants BT its window and
waits up to 25 ms for calibration done; `end_reset` wakes BT back up
and reports `EndReset::RecalibrationNeeded` when the caller must re-run
calibration (re-arming the TIMING4 gain/DC/IQ-cal bit via
`set_timing4_gain_dc_iq_cal`).

Channel map: `update_wlan_channels` rebuilds the WLAN channel map for
the current 2 GHz channel (±10 MHz, ±20 more for HT40, plus a 7-channel
guard) and sends it to BT; 5 GHz channels are skipped.
`get_max_txpower` caps concurrent-TX power at `0x14` (HT20) / `0x10`
(HT40) when concurrent TX is on, else no cap.

Weights: `btcoex::set_weight` / `bt_stomp` program the WLAN weight
tables (`mci_wlan_weights` for AR9462/AR9565, `ar9003_wlan_weights`
otherwise) with the concurrent-TX priority overlay; `enable_mci` /
`disable_mci` write the weights and the quiet-ack CTS enable.

2WIRE/3WIRE: `btcoex::init_btcoex_hw` computes the `AR_BT_COEX_MODE`
/ `MODE2` / `MODE3` register images from the fixed Linux config
(slotted mode, TX-state/TX-frame extend, quiet collision,
priority time 2, first slot 5, hold-RX-clear, beacon-miss threshold
50) — the `AR_SREV_9300_20_OR_LATER` rx-clear-polarity inversion
always applies, and the SoC first-slot (`0x1d`) / time-extend (`0xa`)
overrides plus the mode3 image are ported behind an `is_soc` flag
(no in-tree part is a SoC). `init_2wire` / `init_3wire` program the
baseband input-enable bits, the BT-active/BT-priority input muxes
(`AR_GPIO_INPUT_MUX1`, non-SoC only) and the GPIO request-in wiring
(drive NO in `AR_GPIO_OE_OUT`); `enable_2wire` only requests the
WLAN-active GPIO out muxed to TX_FRAME, while `enable_3wire` programs
the mode/weight registers (`AR_BT_COEX_WL_WEIGHTS0`/`1` `0x8174` /
`0x81c4`, `AR_BT_COEX_BT_WEIGHTS(i)` `0x83ac + i * 4` — distinct from
the MCI weight registers), the quiet-ack CTS enable, clears
`AR_PCU_BT_ANT_PREVENT_RX` and requests WLAN-active out muxed to
RX_CLEAR_EXTERNAL. `deinit` is a no-op on AR9003 (Linux's
`ath9k_hw_gpio_free` returns early for non-SoC parts).
`btcoex_enable` / `btcoex_disable` dispatch on the scheme (NONE
returns early on enable; MCI delegates to `enable_mci` /
`disable_mci`; 3WIRE disable parks the mode at `AR_BT_QUIET |
AR_BT_MODE` and zeroes the weights); enable programs the BT-active
pull-down in `AR_GPIO_PDPU` for the non-MCI schemes. The
pre-AR9300 `AR_BT_COEX_WEIGHT` writes, the pre-AR9300
`set_gpio` in disable and the AR9271 `0x50040` clear are not ported
(no in-tree part takes those branches). The owner does not call any
of these paths yet (see below); the dispatcher is the surface it
will call.

GPIO: `observation_set_up` routes the MCI (or TX/RX, or BT) observation
signals to GPIO 0..3 (and 5) per the `ATH_MCI_CONFIG_MCI_OBS_*` bits;
the MCI GPIO mux values are `MCI_WLAN_DATA 0x16`, `MCI_WLAN_CLK 0x17`,
`MCI_BT_DATA 0x18`, `MCI_BT_CLK 0x19`.

Profiles: `Mci.profiles` is the driver-layer BT profile list
(`mci.c::ath_mci_profile`, `struct ath_mci_profile`): up to 8 entries
(7 ACL + 1 SCO) keyed by connection handle, with per-type counts, the
critical-link bitmap (`num_mgmt`), the aggregation limit and the voice
priority. `handle_interrupt` routes coex-agent GPMs to
`process_profile_msg` (`mci.c::ath_mci_msg`, profile arms only) after
the hw-layer `process_gpm_extra`: profile-info GPMs add, update or
remove entries from the 10-byte payload image (`type/linkid/state/
role/rate/votype/T/W/A` at bytes 6..16, `T` little-endian u16),
status-update GPMs maintain the critical bitmap for handles with no
profile, and either change re-runs the duty-cycle scheme.
`update_scheme` (`mci.c::ath_mci_update_scheme`) selects the duty
cycle from `ath_mci_duty_cycle` by profile count with the single-SCO
(`T` 12/6), single-PAN-or-other-ACL (40% on AR9565, 35% otherwise,
period 53 ms), single-HID, two-profile and three-or-more special
cases, the basic-rate +20% bonus capped at 90%, and the 2 GHz non-HT
period halving; `ATH_MCI_CONFIG_DISABLE_TUNING` (`0x4000`) skips the
tuning block while the period halving and BDR bonus still apply. The
scheme outputs (`duty_cycle`, `btcoex_period`, `bt_stomp_type`,
`btcoex_no_stomp`, `aggr_limit`, `concur_txprio`) are stored on the
list. The state calculation runs inline in the GPM walk; each update
increments a scheme revision. The EDMA packet owner applies that revision
before returning from interrupt service, cancelling both old deadlines,
disabling weights, copying the concurrent-TX priorities and starting a
new period on 2 GHz. A 5 GHz transition disables weights and cancels
timed work. The current signed owner is legacy20 (`is_ht` remains false).

`MciLink::new` initializes the driver timer defaults from
`gpio.c::ath_init_btcoex_timer`: period 45 ms, duty 55%, LOW stomp,
no-stomp edge at 20 ms. Profile updates use the MCI scheme above (for
example PAN's 53 ms period becomes 26 ms on legacy 2 GHz, with a 16 ms
no-stomp edge on AR9462 or 15 ms on AR9565). `service_duty_cycle` follows
`ath_btcoex_period_timer` / `ath_btcoex_no_stomp_timer`: LOW becomes NONE
at the second edge, ALL becomes LOW, and a new period restores the
selected stomp weights. Late service starts one fresh period and discards
the previous period's no-stomp edge. Zero periods and a no-stomp edge
beyond the period fail the owner rather than spinning the worker.

The existing async netdev worker sleeps until the earlier of its 20 ms
housekeeping tick and `Engine::coex_wait_us`; no lock spans the await.
Timed edges are serviced even without an IRQ cause. They use the original
packet port's current authority and register checks; the deadline grants
none. Stop, reset preparation and WoW cancel both deadlines before
hardware mutation; successful start/reset completion or WoW interrupt
restoration requests an immediate fresh period. An access or MMIO failure
cancels both deadlines and fails the packet owner, suppressing later
writes. No independent timer task can race calibration or power changes.

Audio feedback follows `ath9k_mci_stomp_audio` and
`ath_btcoex_period_timer`. The station's existing associated-beacon hook
feeds the exact `BeaconRssi` LPF after native RX validation. Association
resets the RSSI observation to marker 127; timer pause/resume and profile
gaps retain the audio-period history. SCO/A2DP clears the counter above
25, increments it at or below 25, and selects the literal AUDIO weights
on the fifth weak period. The later no-stomp edge still uses the configured
profile stomp, rather than the temporary AUDIO choice. Native station over
EDMA/GPM tests cover both chips, foreign/invalid observations, literal LPF
boundaries, lifecycle history, new-peer reset and access failure. All three
audio cases pass on x86_64. The calibrated-power and NETWORK_SLEEP work below
awaits validation; physical coexistence remains unmeasured.

The concurrent-TX callback shares the associated-beacon RSSI LPF and
marker 127 with audio. Five consecutive periods at RSSI>=40 enable it and
five below 40 withdraw it; opposite-sign history resets, while timer pauses
and profile gaps preserve source history. Only 2GHz with the source config
CONCUR_TX bits admits a transition. The immutable selected calibrated Plan
is retained: concurrent mode caps exactly fourteen HT20 targets 8..22 at
0x14 half-dBm, preserving legacy/HT40/calibration fields. This grants no HT
packet profile. The actual retained N46A/N65A CapOp encloses complete power
programming and readback, with current PCI/host/RFkill/RTC checks per access.
Concurrent flags/weights commit after full verification; ordinary accesses
compare against that last verified table. Partial mutation closes admission
and can retain uncertain DMA. Reset restores base expectations only after
real parked reset/calibration and full base-plan readback. Revised N46A/N65A
identities bind both plans and this recipe, requiring fresh qualified records;
magic, 128-byte layouts and filenames remain unchanged.

FTP consumes only the real N46S NETWORK_SLEEP observation in §3.13 and
validated DATA-present counts. An awake interval or late elapsed time is
not sleep credit. AR9565 config 0xa4c1 still disables FTP stomping;
AR9462's 0x2201 permits its source path.

Deliberate deviations, all documented in code: the Linux deadbeef spin
loops (`reset_req_wakeup`, `set_power_awake`) are bounded at 1000
iterations instead of looping forever on a dead card; `end_reset` does
not run calibration itself — the caller owns the run. Linux never
assigns `mci->wlan_ver_major/minor`, so the coex version response
answers 0.0, kept verbatim. AIC is hard-disabled in Linux
(`ar9003_aic.c` returns false), so the AIC states read 0.

The concurrent-power and N46S/FTP producers are linked; their 14 native
cases await validation. Native 2WIRE/3WIRE enable/init call sites remain
separate work. MCI DMA/message/IRQ/reset/channel and periodic-check
integration, plus the WoW flag, are wired as described above; first and
in-place reset share the actual source MCI calibration handshake and close
producers before mutation. Fixture tests cover the message exchange, capability
gating per chip/OTP, interrupt routing, GPIO mux programming, the GPM
walk, the calibration handshake, and the BT profile list + duty-cycle
scheme (profile add/update/remove, the SCO/ACL caps, status-update
management counting, the flush on stale BT info, and every scheme
branch including `DISABLE_TUNING`). Native EDMA/DMA-GPM tests also cover
both chips' timer boundaries and literal weight images, equal-output
profile rearming, critical-management ALL-to-LOW, late service, 5 GHz,
reset/WoW/stop cancellation and failed authority/MMIO suppression, plus the WoW `mci_enabled`
wiring (flag storage, the probe-time capability computation, and the
`AR_RTC_KEEP_AWAKE` / `AR_STA_ID1_PWR_SAV` branches in `enable`).

### 3.13 AR9462 qualified native NETWORK_SLEEP and FTP continuation

The actual retained AR9462 2GHz legacy20 owner can request a separate signed
N46S v1 companion. It binds original N46A identity, actual MAC and complete
calibration report, exact-primary/country/current host permission, immutable
original/capped power plans, WARegVal, measured antenna and complete static/
transition envelope. Source identity cannot be borrowed from AR9285 HT/N85S
or AR9565. N85S request/record bytes are unchanged. No measured record is
provided; missing N46S leaves the station awake and PS unsupported. A current
N46S advertises the existing false default until an explicit desired request.

The retained PS owner composes actual AR9003 EDMA PM Null and PS-Poll with
terminal on-air ACK receipts, matching-peer TIM/AID/TSF programming and
AUTOSLEEP timeout 80, with S2 TIM/DTIM/CAB/TSFOOR IRQ or existing 1ms poll
ownership. Controls use no CCMP PN; DATA still passes its independent key/
PN/replay admission and only gains the current PM bit. Queued controls,
security replies, RX/CAB and buffered peer receipts keep it awake. A desired
state supersession retains the published original notice until its real
ACK, then sends the current corrective notice.

Sleep requires actual all-QCU idle, running RX FIFOs/mode, installed timers/
IRQ/MCI state and RTC ON. It follows source order: STA_PWR_SAV, clear MCI
RX_HW_MSG_MASK0x23e, clear ForceWakeEN, 30us, WA without D3_L1_DISABLE,
then bounded actual RTC SLEEP4. Wake restores WA before ForceWake/50us/ON,
the source MCI LNA workaround and clearing STA_PWR_SAV. Only then may
ordinary PHY/rate/DMA accesses resume. SHUTDOWN or partial clock mutation
fails terminally with original mapped DMA retained.

FTP receives a one-use current N46S sleep observation before ordinary
service wakes the device. Actual RTC/PM/ForceWake/WA/MCI readbacks and the
retained successful native sleep owner produce it. One due source callback
adds one configured period only for that real sleeping owner; delayed
service does not fabricate missed callbacks. A later awake period with
accumulated wait>100ms, NeedFtpStomp, PAN/otherACL and fewer than five
validated DATA-present MPDUs selects LOW_FTP, then counters reset. Null,
CRC/rate/descriptor failures and multi-buffer continuations do not count.
AR9565's source config disables FTP and receives no N46S alias.

First and same-channel reset share source start_reset/reset/init_cal_req/
init_cal_done/end_reset/enable/check_bt/channel-map under the original
Grant. Producers close before reset and reopen only after the complete
tail. If S was ever loaded, a changed calibration report closes that
generation; an established S source is never replaced. Otherwise actual
new report facts may refresh. Successful same-channel recovery resyncs
TIM/TSF and requires a fresh beacon. Bound N46S excludes separately
qualified WoW; ordinary suspend still retires DMA through FULL_SLEEP.
Existing WoW remains available when S was never bound. Bounded deadbeef
wake polls refuse ambiguous completion.

Raw sleep/wake reads and writes check the original EEPROM-decoded RFkill
GPIO/polarity inside the current N46S/N46A/PCI invocation before the requested
MMIO. This includes the first WA/ForceWake/MCI/STA access while sleeping,
before ordinary post-wake physical readback can run. Asserted, all-ones or
deadbeef GPIO observations latch terminal power failure and retain sleeping
ownership. Switch release cannot revive that generation or prove RF reset,
awake completion or DMA retirement. A scoped RAM ECAM/BAR native case covers
both polarities, assertion between raw accesses and source/PCI revocation.

N46S is 128 bytes, little endian: `N46S`/v1/flags0/header128; total128;
vendor168c/device0034; identity32; actual MAC6; channel/20MHz/RXmask/TXmask;
measured antenna/complete-program peak/qualified ceiling as i16 half-units;
fixed 16-byte program body; actual facts digest32; reserved16 zero. The
filename is `ath9k/ar9462-sta-ps-v1-ch<N>-<mac>.bin`, loaded through current
trusted firmware authority. Original N46A, N46S and current occupied-span
policy all enclose effects. Power indices are not radiated measurements.

Fourteen native cases cover concurrent power/RSSI, actual Native
revoked-source refusal, legacy/WPA2 association/control/PSPoll/buffered
DATA/replay/PN/wake order, real sleep-only FTP and late callback,
supersession/source loss, malformed/cross-part/changed-calibration/current
policy records, partial clock mutation and bounded deadbeef wake. They await
validation, and physical board/transient/coexistence/suspend acceptance
remains open.

### 3.14 Explicit AR9485 manual WLAN/BT RX antenna sharing

`ath9k::manual_bt_sharing_request()` returns the factual
`ManualBtSharingQualificationRequest` for the exact completed original
N48A, calibrated report, immutable power plan, EEPROM/PCI inputs, current
host permission and selected source bodies. It grants no setting or effect.
`manual_bt_sharing_requested()` reports the requested setting under current
sources, without claiming physical measurement. The async
`set_manual_bt_sharing(bool)` is an explicit physical-radio request consumer;
it is separate from the nl80211 TX/RX chain-mask interface. Record presence
and PCI flags never request enablement.

The implemented scope is canonical BT-capable `168c:0032` with raw combining
capability and a complete current legacy20 station. `0037` does not acquire
BT capability from the AR1111 name. An EEPROM RFkill pin that conflicts with
the source WLAN-active GPIO5 refuses before effects. The setter serializes
CONTROL, the retained physical owner and its station, withdraws the receive
epoch and proves the existing EDMA pause/BME-off path while retaining rings.
It then installs a distinct current N48D companion, drains older counted
source/publication scopes, and runs the source program. Cancellation while
installation is pending closes the latch permanently.

Coexistence-off is established by `btcoex.c:406..437`: canonical3WIRE
GPIO5 plain output, `AR_BT_COEX_MODE = 0x1c00`, mode2 and both WLAN/four BT
weights zero. Readbacks precede manual switch effects. The exact
`ar9003_phy.c:1554..1628` AR9485 helper selects EEPROM or canonical CUS
switch-COM2, raw LNA/gain and LNADIV/fast-div fields, then capable LNA1/LNA2.
Each scalar retains original PCI, N48A, N48D, power/PHY and configured RFkill
checks; write/readback uncertainty closes the generation. Scanner history
is rebased against the actual resulting fields and resumes group2 only
for an explicit enabled setting. The same retained rings resume afterward.
Normal native accesses re-prove the off registers and retained switch,
LNADIV/fast-div and preserved fields; scanner-owned fields keep their existing
checked receipt protocol.

N48D v1 is128 bytes: magic `N48D`, `[1,0,128,0]` at4, length128 at8,
PCI `168c:0032` at12, request identity at16, MAC at48,
`[channel,20,1,1]` at54, signed little-endian half-dB antenna gain/conducted
peak/EIRP ceiling at58/60/62, and64 reserved zero bytes. The signed measured
antenna gain must cover the original gain; the complete-program peak plus
gain must fit the current host ceiling and signed ceiling. It covers every
enabled/disabled/manual transition, scanner state, original periodic
NF/IQ, retry/automatic response and EDMA pause/resume state. No measured
record is supplied. The registry filename is returned by the request API.

A stable dynamic latch belongs to the physical owner and every native and
host publication token, including tokens captured before manual enablement.
Actual scalar/config/DMA/IRQ effects, RX copying, rings, carrier-up and stack
callbacks invoke the current companion. Counted scopes permit callback
reentry without holding a spin lock. Explicit disable retains N48D; it never
downgrades to the baseline grant. Revocation, failure or cancellation retains
the companion and closes later effects.

This first manual program takes the terminal-park lifecycle branch:
reset, retune or system suspend retires host and actual DMA under the old
current companion, then permanently parks and reserves the physical owner.
An unproven stop retains DMA. Removal also keeps the physical address/source
reserved; DMA-idle alone proves no antenna reset or companion retirement.
There is no plain N48A rebuild, enabled-state replay or fabricated cleanup
receipt. A future restartable program needs a separately qualified transition
and a companion matching the new actual report before publication.

The separate AR9565 N65D scope is specified in §3.15. It uses actual MCI
stop/cleanup and permanent producer retirement rather than treating
STOMP_NONE weights as off. No missing EEPROM value is inferred, and no
group2 alias is admitted.
Three source/model regressions cover this scope and await validation.

### 3.15 Explicit AR9565 local coexistence shutdown and group3 manual sharing

The same explicit request/status/setter API (§3.14) selects a distinct N65D
request for canonical BT-diversity-capable `168c:0036`. Fixed EEPROM
`0xc9`, the exact13 WB335 combining exceptions, original N65A preparation,
actual completed calibration/power plan and a sealed live MCI owner's
configuration/GPM/schedule addresses enter its identity. An absent or
not-ready MCI owner supplies no live-shutdown fact and refuses the first
request; a retired owner retains its original sealed facts for later disable.
The new signed128-byte layout uses `N65D` and PCI0036; other fields follow
N48D, with a separate source recipe/identity and registry filename. N48D,
N65A and PCI capability alone cannot authorize this program.

CONTROL/physical-owner/radio serialization first pauses actual EDMA. Under
current N65D/N65A and original PCI/RFkill/host gates, the transition verifies
the real MCI-mode bit, GPM address/length and schedule address against that
retained owner before mutations. The actual concurrent-power owner restores
and reads back its immutable uncapped source plan before priorities are
withdrawn. It cannot clear a power flag to invent that restoration.

Every GPM, duty/FTP/audio, interrupt, calibration/reset and re-enable producer
is then permanently retired while keeping the original live engine state for
the source stop operation. The exact `ar9003_mci_stop_bt(false)` mute,
LNA-update-disable, optional LNA_TAKE and SYS_SLEEPING message sequence runs,
followed by unconditional `ar9003_mci_cleanup`
(`ar9003_mci.c:785..815,1038..1051,1281..1287`). Readbacks of
`BTCOEX_CTRL=0`, both MCI interrupt enables zero and LNA-update-disable set
prove **local coexistence off**. They prove neither remote Bluetooth RF
sleep nor DMA idle/reset. The original GPM storage, engine state, IRQ/source
ownership and physical address remain retained; source, pointer or readback
uncertainty closes the shared latch before any antenna program or restart.
Pending MCI causes cannot copy GPM or re-enable the retired engine. Ordinary
concurrent-power and calibration/reset entry points also reject this bound
manual scope.

Only after those receipts does `ar9003_phy.c:1629..1658`'s AR9565 helper
write raw LNA/gain fields, then LNADIV, RX-protect, fast-diversity,
RESTART/M2FLAG and WLAN-LNADIV force-on in source order. Disable clears those
same fields and restores main LNA1/alternate LNA2. It writes no AR9485
switch-COM2 or3WIRE GPIO program. Normal accesses verify local MCI off and
the installed manual/preserved fields under the retained joint sources.

The retained RX owner instantiates the distinct source group3 program:
early LNA2/LNA1 threshold -3, LNA1/LNA2 threshold +3, scan threshold -9,
strict final switch delta +3 in normal and quick scans, and the full group3
bias table including `0x39`, `0x3f` and6 (`antenna.c:123..133,544..590`;
`ar9003_phy.c:1516..1519`). Common scan bookkeeping is shared; group2
thresholds and bias choices are never used for AR9565. Valid native legacy
EDMA observations and the existing per-effect receipt protocol remain
mandatory.

N65D's measured complete-program peak/gain must cover both original power
states, every group3 antenna/bias state and manual/shutdown transition,
periodic NF/IQ, retries and automatic responses, pending/timed-out MCI
messages and Bluetooth that remains active or whose remote state is unknown.
No remote acknowledgement or physical measurement is invented. The same
dynamic latch covers earlier and later publication tokens; explicit disable
retains N65D and never restarts MCI. Reset/retune/suspend/removal take the
terminal retained-owner path from §3.14, with no plain N65A reconstruction.
Three more source/model regressions await validation; no physical RF,
DMA terminal or system acceptance result is claimed.

### 3.16 Optional separately measured AR9462/AR9485/AR9565 ANI

`native_ani_request() -> Result<PeriodicAniQualificationRequest, BringUpError>`
returns captured original-generation request metadata: identity, MAC and
registry filename. It performs no measurement, asset lookup or live upgrade.
The original cold native composition makes one optional lookup before any
packet effect. Only `NotFound` keeps the ordinary A program. A present bad,
unsigned, mismatched or revoked P record is terminal. PCI0034/0032/0036 use
distinct N46P/N48P/N65P records; AR1111/0037 is outside this continuation.

P v1 is128 bytes, with family magic at0, `[1,0,128,0]` at4, length128 at8,
vendor/device at12, request identity at16, MAC at48, channel/20/RX-mask/TX-mask
at54, independently measured antenna gain, complete-program conducted peak
and ceiling as signed little-endian half-dBm at58/60/62, then64 reserved zero
bytes. Filenames are `ath9k/ar9462-ani-v1-ch<FREQ>-<MAC>.bin` (similarly
ar9485/ar9565). Identity frames selected actual source bodies and binds the
original A identity, full actual completed calibration report and immutable
power Plan, actual masked INI coefficients, source44MHz full-rate20 clock,
current country/host ceiling and both native MCI power plans. Report/Plan
field serialization uses their source-bound Debug representation; it never
hashes Rust padding or claims compiler/binary identity. The complete measured
peak must cover every enabled ANI level/transition together with original
NF/IQ, firmware-free retry/automatic response, board/antenna and MCI states.
No existing A, N46S, N48D or N65D meaning is widened.

`ar9003/ani.rs` composes Linux `ani.c`, `ar9003_phy.c:1062..1450` and
`ath/hw.c:142..190`. The original Native reads actual MIB and PHY-error
counters, freezes/reads/clears/unfreezes the actual cycle counters and uses
`(cycles-rx-tx)/44000` listen milliseconds. Zero/negative listen restarts;
decreasing/overflowed PHY counters fail closed. The station's admitted bound
peer beacon producer supplies the source fixed-point RSSI filter. Due1000ms
polls run only at actual eligible packet idle, after the ordinary receive
drain, with no in-flight TX. The source300ms accumulated-listen decision uses
AR9003 OFDM high3500/1000 and low900/400, CCK high600/low300, alternating
lowering, the low-RSSI CCK cap, full OFDM/CCK tables and actual INI-relative
firstep/spur fields clamped to20/22. AR9462/9565 skip weak-detector threshold
writes; their USE_SELF_CORR_LOW bit still follows source. AR9485 restores
the captured weak thresholds or sets source off values. Only AR9462 with
actual multichain RX changes MRC-CCK; AR9485/9565 never access that control.
Preserved fields survive each checked RMW, and live expected coefficients
advance only after every actual write/readback and counter restart succeeds.

The same stable physical latch used by native and captured host publication
tokens jointly invokes P/A/current host policy/PCI. Every later ordinary
native operation checks the installed ANI coefficients; only the serialized
ANI adapter may mutate its changing receipt, retaining fixed power/clock/
RFkill/PCI checks per scalar. Existing NF/IQ continues through its original
owner. P refuses N46S power-save binding and manual D requests before effects.
P reset/retune/suspend/removal takes the retained terminal-owner path from
§3.14; no plain A rebuild or DMA/RF terminal proof is inferred. Source,
hardware or receipt loss closes later effects and keeps the original sources,
address, MCI state and uncertain DMA owned. Two source/model regressions
cover actual counter decisions/chip controls, zero listen, ignored writes
and independent P-cap revocation; they await validation.

### 3.17 Monitor mode (passive capture, built-in)

`WirelessModes::MONITOR` is advertised built-in only; the `.ko` netif
bridge carries no monitor surface and never advertises it. The single
netdev switches station/monitor down-only (`NL80211_CMD_SET_INTERFACE`
refuses while administratively UP or associated), moving to the
radiotap link layer (link type 803). `NL80211_ATTR_MNTR_FLAGS` accepts
only CONTROL|OTHER_BSS; ACTIVE/injection, FCSFAIL, PLCPFAIL,
COOK_FRAMES and SKIP_TX refuse, and no monitor TX hook is installed.
A receive-only 20 MHz channel this radio's mask and current
regulatory policy admit is retained while down (wider geometries
refuse, never narrow); administrative UP cold-retunes through the
§3.5 generation path if needed, programs the promiscuous
`AR_RX_FILTER` profile (UCAST|MCAST|BCAST|CONTROL|BEACON|PROM|
PROBEREQ, Linux `ath_calcrxfilter` for a monitor opmode) with
readback, and only then begins the AF_PACKET capture generation.
Capture is the exact MPDU minus FCS (QoS DMA pad removed) with
radiotap frequency and measured signal only, published solely to
AF_PACKET — never Ethernet/IP/XDP ingress or the station RX epoch.
FCS/PHY/MIC/decrypt-error frames drop; protected key-miss ciphertext
captures raw; A-MPDU subframes capture individually. DOWN, a mode
switch or generation retirement ends the token and restores the
station filter before station service; a selected monitor role
blocks idle FULL_SLEEP (§3.11). Fixtures:
`smoke_ath9k_monitor_capture_decode` (descriptor classes) and
`smoke_ath9k_monitor_capture` (mode/channel/flags, filter receipts,
multi-frame publication, DOWN fence). Hardware capture is untested.

## 4. Invariants

- PCI parking is verified by command-register readback before BAR sizing: BME
  and memory decode off and INTx masked. Decode is enabled only after sizing
  writes are restored; MMIO follows that readback. Additional
  matched singleton radios are parked with BME/memory decode off and rejected.
  Repeated dispatch of the owned address fails before parking.
- BME, MAC RX, all ten TX queues and interrupts remain disabled throughout
  identification, preparation and initial calibration. PHY activation is confined to
  the policy-bound calibration continuation; packet rings are allocated only
  after its complete retained receipt. The common table's cleared DIAG_SW is followed by restored
  RX_ABORT/RX_DIS, which remain set through calibration.
- Optional N85P1 keeps those initial receipts immutable. Live host writes
  require actual TX/control idle and RXabort/state0 with retained original
  mappings; current P/live readback replaces only dynamic calibration fields.
  Bounded actual measurement keeps prior coefficients current. No mutation,
  timeout or scheduler intent fabricates a fresh calibration or DMA receipt.
- Packet start requires complete aligned 32-bit DMA extents and verified ring
  programming before BME activation. TX status is terminal only after descriptor
  completion and queue idle; RX completion is acquired before status/payload.
  A null-terminated RX list retains its last consumed descriptor until a
  successor completes. Stop follows Linux `recv.c::ath_stoprecv` and
  `mac.c::{ath9k_hw_stopdmarecv,ath9k_hw_abort_tx_dma}` with bus mastering
  still on: DIAG RX abort/disable, RX filter clear, MACMISC observation bus,
  AR_CR_RXD with 1000 x 10 us RXE polls and the pre-AR9300 DMADBG_7 `0x1c0`
  hang signature, then AR_Q_TXD for all ten QCUs with forced quiet collision,
  idle-high channel and ignored backoff while each QCU's pending count and
  TXE bit are polled up to 1000 times 5 us apart. IER is cleared and BME is
  disabled with readback. Only if every step succeeded and post-BME-off BAR
  reads (which order behind earlier device-posted DMA writes; the native port
  requires PCIe Device Control Relaxed Ordering disabled, otherwise the proof
  is refused) still show RXE,
  TXE and pending counts clear, RX parked and IER off, are the rings and
  buffers released (`Packet::reclaimed`). Any timeout, hang signature or
  access failure keeps every mapping pinned for the rest of the boot. The
  terminal owner leaves AR_Q_TXD set rather than Linux's final re-enable.
- Hardware key-cache entries remain invalid. Protected KeyMiss frames with no
  other errors may lack FrameOK and reach software CCMP authentication;
  unprotected frames require FrameOK. Neither path bypasses MIC/replay checks.
  A consumed error/status frame alone does not establish an RX-idle fence. M4
  commit needs an idle ring or a step that consumed 32 entries, more than the
  ring holds (§3.2, "Receive steps and queue bounds"). Plaintext delivery needs
  neither.
- Register and EEPROM waits use the scheduler's bounded responsive wait;
  reset settling delays are measured in time, not CPU iteration counts.
- EEPROM reads trigger by reading `0x2000 + word * 4` and accept data only
  after the status busy/protection bits clear. Word indices are bounded.
- The map starts at EEPROM word 64 and has 188 words. Magic-driven word
  normalization precedes EEPROM-field endianness handling; checksum is
  validated over the declared bounded even length. Version major 14 and
  minor at least 1 are required.
- Factory MAC is nonzero/unicast and AR9285 chain masks are single-chain.
  Factory regulatory identifiers do not themselves grant transmit rights.

## 5. Architecture notes

The register protocol is shared by both NARF architectures. Byte-order
normalization covers ordinary, word-swapped and big-endian-field EEPROM
images. The 376-byte layout was checked against the packed structs from
local Linux `ath9k/eeprom.h`.

## 6. Dependencies

PCI authority and MMIO come from `bus/`, coherent masked DMA from `io/`,
retained state from `lib/`, and responsive waits from scheduler/time.
Shared `wireless/` supplies policy, MLME, RSNA and packet keys; `crypto/`
supplies fallible entropy and AES-CCM, and `net/` owns DHCP/Ethernet delivery.

## 7. Stage assignment

Stage 5. The HT20, RX STBC1, RTS/CTS, original A-MSDU, recipient BA and
receive/publication-epoch tests pass the native Wi-Fi suites on x86_64 and
aarch64; they do not attest physical EEPROM, calibration, RF, DMA or AP
interoperability qualification.

For the initial retained station profile, Traced smokes exercise the live
identification helper, complete EEPROM extent, reset register order,
endianness/checksum/version validation and invalid/busy hardware cases.
Independent hashes from Linux cover every address/value pair for all four
production INI choices; fixtures also verify PLL/RF values, analog delays,
BAR bounds and that packet/PHY engines stay disabled.
Native Rust tests exercise production modal/RF, detector, rate, channel,
calibration, MAC and packet owners using fixed reference data and explicit
hardware/protocol invariants. Rust tables and provenance retain source citations;
no reference source is extracted or compiled for validation, and no temporary
Rust comparison adapter is generated.

Rate cases cover exact/interpolated/clamped target piers, CTL flags,
specific/world regulatory groups, antenna gain and zero ceiling. All 65,536
EEPROM identities exercise the shared factory resolver. Register models check
actual capability revocation before invalid MMIO and stop later writes on access
loss. Thirty-two calibration traces and 35 IQ vectors cover XE2 identity,
high-power PA skip, carrier-leakage retry, inherited state, signed clipping and
wrapping intermediates. Withheld completions, cancellation and policy overlap
keep packet engines and bus mastering closed.

Forty-eight channel cases cover channels 1/6/13, eight signed spur offsets and
zero/nonzero inherited state, including Viterbi packing and boundary rejection.
Cold retunes (§3.5) repeat this sequence for every admitted primary; fast
channel change is deliberately not used. Descriptor tests retain 72 TX
vectors, ten RX-status vectors and ten MAC/PCU/queue/DMA traces. They check
complete extents, status, current authority and terminal storage ownership
independently of caller buffers.

The shared AP consumes actual descriptor/DMA bytes and produces RX descriptors.
Device conversations run Open/WPA2 through the real kernel DHCP client and exact
bidirectional IP, including held/modified/cancelled M4, entropy/peer deadlines,
policy restriction and concurrent disconnect/publication. Fixture assets cannot
authorize real hardware.
Active-discovery cases consume actual DMA Probe Requests, supply matching native
Probe Responses, and continue through Open/WPA2 DHCP/IP. Directed/wildcard and
binary/maximal SSIDs, preflight rejection, held/failed completion, policy loss,
cancellation and associated-scan rejection have native regression coverage.

Adjacent `REFERENCE.md` files document fixed-vector coverage and update rules.
Review fixture values independently against the documented contract. These
software/model checks supply no physical calibration, RF, IRQ or interoperability
measurements.

## 8. Remaining software and physical acceptance

The AR9285 one-shot calibration, packet owner (MSI or 1 ms polling) and
station profile are implemented. Hardware testing requires an exact
EEPROM-bearing device, authenticated deployment policy and measured
RF/calibration acceptance. No RF or AP interoperability has been demonstrated
by the model tests.

The AR9285 feature rows and their current scope:

- `additional_channels`, `channel_retuning` cover admitted primary
  channels1–13/full-rate20 in §3.5 and pass on x86_64 and aarch64; Japan
  CCK-only channel14 remains unadvertised. The cold reset keeps the netdev
  name and ifindex but drops keys, BA and association.
- `ht40`, `sgi40` cover the exact measured AR9285 revision2 full20/40
  program in §3.6 and pass on x86_64 and aarch64. Version3 is distinct from
  every accepted20-only v1/v2 contract; actual fresh40 calibration and real20
  fallback before keys/DATA are mandatory. Physical acceptance is pending.
- `factory_profile_selection` covers the admitted AR9285 `eeprom_4k` map and
  all four TXGAIN/SYNTH9 gain choices in §3.8, including raw big-endian
  fields through actual20/40 factory/PHY/cal/native paths, and passes on
  x86_64 and aarch64. Linux names no additional AR9285 map selector; other
  layouts belong to their own chip rows. External measured assets and
  physical acceptance are pending.
- `periodic_calibration` covers the admitted distinct N85P1 always-awake
  full20/40 program in §3.10. Actual IQ/ADC, PA/NF and ANI continuations
  retain the original native/key/BA/capture owners and separate current
  full-program qualification; no static H or S1 tracking authority is
  inferred. Its six native cases pass on x86_64 and aarch64; physical
  acceptance is pending.
- `larger_tx_aggregates` covers distinct signed N85T4 bounded3–8-member
  AR9285 sender programs in §3.7. Actual N-slot DMA, half-BAW/factor/air/4ms
  sizing, per-member BA/retry/BAR/key-epoch ownership and public IPC are
  implemented. Legacy1/2/3 stay two-member;64-member aggregation is
  unadvertised. Its seven native cases pass on x86_64 and aarch64; physical
  qualification is pending.
- `tx_amsdu` is inapplicable and has no ledger row: Linux ath9k never sets
  `IEEE80211_HW_TX_AMSDU` (`init.c::ath9k_set_hw_capab`), so mac80211 forms
  no TX A-MSDU for this driver and there is no Linux reference path.
  Natively the TX maps are `descriptor::MAX_MPDU + 2` (2306) bytes and
  `descriptor::transmit_ht` rejects longer frames; `N85H` hashes
  "noTXAMSDU". The shared `station_security::transmit_amsdu_qos` encoder
  exists but needs larger maps and a separate measured record.
- `idle_full_sleep` covers the admitted Passive/unassociated
  original-controller baseline in §3.11: counted native/control/wake users,
  public desired/status controls, retained100ms continuation, full terminal
  DMA/IRQ proof before actual D0 SHUTDOWN and fresh actual20 cold wake.
  Production-driven from the supervisor (unassociated + quiet netdev) and
  left by netdev scan/connect/config activity (§3.11). Associated retention,
  runtime PCI D3 and physical board wake measurements are not inferred. Its
  nine cases pass on x86_64; aarch64 and physical acceptance are pending.
- `station_network_sleep` covers the admitted optional AR9285 N85S1 program
  in §3.9: actual public desired setting, PM notice/PS-Poll receipts,
  TIM/DTIM/CAB timers, source-qualified real awake/sleep access and terminal
  DMA ownership. Its eight native cases pass on x86_64 and aarch64; external
  measured physical acceptance is pending. Missing S preserves default awake
  operation.
- `host_bus_pm`: the native implementation passes on x86_64 and aarch64;
  bus/pcie also covers current child authority, scoped ECAM fixtures and an
  absent parent capability list.
  The read-only `narf_bus::pci_express::parent_link_control` runs inside
  the child's current capability invocation and reads its immediate
  registered bridge, without minting bridge authority or changing platform
  ASPM policy. A nonzero parent L0s/L1 field enables the exact AR9285
  `ar9280PciePhy_clkreq_always_on_L1_9280` table, 1ms settle and D0 WA/PM
  settings during probe, reset/resume and pre-calibration start. Disabled,
  missing or unavailable parent ASPM never causes these device-local writes.
  The retained owner remembers whether it applied D0 workarounds, keeping the
  D3 half paired even if platform link policy changes before suspend.
  After the cold-reset half of system suspend, before FULL_SLEEP, the owner
  clears PM_CTRL L1 enable and WA bits6/7; the actual retained SYNTH9 XE2
  fact controls WA bit23. Native tests assert source-literal D0/D3 programs,
  preservation of unrelated bits, authority loss, and reset/workaround/sleep
  ordering. No endpoint or shared-bridge Link Control is written.

Interrupt-driven service (`irq.rs`) follows Linux `pci.c` with
`ath9k_use_msi`: one MSI vector is discovered, programmed and installed with
delivery disabled after MAC preparation (`Native::arm_msi`); failure leaves
the owner on 1 ms scheduled polling, since no INTx route is claimed. After the
rings start, `Packet::enable_interrupts` writes the
`hw.c::ath9k_hw_init_interrupt_masks` + `mac.c::ath9k_hw_set_interrupts`
station mask for imask TX|RX|RXEOL|RXORN|FATAL|GLOBAL (CST on HT silicon):
IMR `0x910004b0` (RX mitigation RXINTM/RXMINTR with RIMT 700/250 us, TXDESC
and TXEOL for QCU0 via IMR_S0/S1, GENTMR because AR9285 lacks AUTOSLEEP),
SYNC_DEFAULT, AR_INTCFG MSI RX-mitigation routing, then
`__ath9k_hw_enable_interrupts` (IER, async MAC_IRQ, sync default, MSI priority
mask and the 200-try AR_PCIE_MSI re-arm). The vector handler only counts and
wakes; the station task brackets each service pass with
`ar9002_mac.c::ar9002_hw_get_isr` (RAC read-clear of ISR/S0_S/S1_S/S5_S, sync
cause clear, AR_RC_HOSTIF pulse on completion timeout) plus
`ath9k_hw_kill_interrupts`, and resumes afterwards as `ath9k_tasklet` does.
RXEOL drops RXEOL|RXORN from IMR until the RX pass completes. FATAL (HOST1
fatal/PERR, completion timeout) fails and terminally stops the owner. The
worker sleeps until the vector, a stack TX enqueue or a 20 ms housekeeping
tick for millisecond MLME/RSNA deadlines. It follows the vector to the CPU
that takes it, as the tasklet does; a polled owner's worker runs on any CPU,
and so do the bring-up, supervisor, reset, remove and resume tasks. Code that
cannot sleep (suspend, resume, a retune, `set_power_save`) waits a bounded time
for a holder of the owner or radio lock on another CPU before it reports Busy.
Stop kills IER/async/sync/MSI
priority enables and disables MSI before the vector is drained and freed; a
failed MSI disable quarantines the vector. Covered by
`smoke_ar9285_packet_msi_cause_kill_resume_and_fatal`. Physical MSI delivery
on AR9285 is unmeasured.

Power transitions are enumerated from Linux `hw.h::ath9k_power_mode`
(`AWAKE`, `FULL_SLEEP`, `NETWORK_SLEEP`) and their callers. Reset forces
`AR_RTC_FORCE_WAKE`; the default owner stays awake unless the optional N85S1
station program in §3.9 is admitted. AR9285 lacks `ATH9K_HW_CAP_AUTOSLEEP`
(`hw.c::ath9k_hw_fill_cap_info`), so sleep entry is software-forced. Named
operations and their separate owners:

- `idle_full_sleep`: `main.c::{ath9k_ps_wakeup,ath9k_ps_restore,ath_ps_full_sleep}`
  use-counted wake,100ms idle timer, RX abort/DMA stop and `FULL_SLEEP` are
  implemented in §3.11 on the retained original controller. Leaving idle uses
  `ath9k_config`'s full channel-reset requirement and fresh actual20 native
  calibration rather than claiming old live keys/register state survived.
- `station_network_sleep`: `NETWORK_SLEEP` station power save with
  `beacon.c::ath9k_beacon_config_sta`/`hw.c::ath9k_hw_set_sta_beacon_timers`
  TIM/DTIM timers and beacon/CAB/PS-Poll/TX-ACK wake conditions, implemented
  with distinct signed N85S1 source authority in §3.9. Linux leaves
  `SUPPORTS_PS` behind the `ps_enable` module parameter (default off).
- `host_bus_pm`: `pci.c::ath_pci_aspm_init` parent-link ASPM L0s/L1 discovery
  and `aspm_l1_fix` (config 0x70c) handling.

System suspend is implemented through `narf_power::device_pm` ("ath9k"):
`pm_suspend` (Linux `pci.c::ath_pci_suspend`, with mac80211's prior
interface stop) retires the station generation and requires its DMA-stop
proof, then `identity::disable_and_sleep` performs `ath9k_hw_disable` (AWAKE
+ cold reset; PLL not reprogrammed since the chip sleeps immediately) and the
forced `hw.c::ath9k_set_power_sleep` FULL_SLEEP entry (STA_ID1 PWR_SAV, RTC
force-wake clear, AR_RC AHB|HOSTIF, active-low RTC reset asserted). A held
owner lock returns Busy so the orchestrator aborts; unproven DMA pins the
owner and fails suspend. `pm_resume` (`ath_pci_resume`) re-disables PCI
RETRY_TIMEOUT (config 0x41) and spawns a generation reset (power-on reset,
identical EEPROM, INI/PLL/RF, calibration, republication); that reset
repeats the `host_bus_pm` parent-ASPM discovery and D0 workarounds. Covered by
`smoke_ath9k_ar9285_suspend_disable_then_forced_full_sleep` plus the
retirement smokes; physical S3 is unmeasured.

Wake-on-WLAN is not applicable to AR9285/AR2427: `wow.c::ath9k_init_wow`
requires PCI `driver_data` `ATH9K_PCI_WOW`, which `pci.c` sets only for
`0x0034` (AR9462) subsystems, and the hardware programming lives in
`ar9003_wow.c` (AR9003 family only). AR9462 WoW is described under
`ar9462_enablement` below.

DMA reclamation is implemented by the terminal stop described in §4 and
covered by `smoke_ar9285_packet_dma_stop_proof_reclaims_storage` (held TX
abort, never-started owner, wedged DCU and RX DMA with exact Linux poll
budgets, DMADBG_7 hang and revoked authority), and by the ownership smoke,
whose model device faults on any access to a released mapping.

Generation reset, rejoin and removal build on that proof:

- `reset`: `ath9k::reset_radio` (Linux `main.c::ath_reset` /
  `hw.c::ath9k_hw_reset`) retires the current generation — host interface
  withdrawn (`interface::retire`), station stopped, DMA-stop proof required
  (`Radio::retire`). An unproven stop pins the owner forever (`pinned`), so no
  successor can start while the function might still master. After verified
  BME-off it re-runs the probe's AR_RTC power-on + warm reset and EEPROM read
  on the same function, requires the identical identity and 376-byte factory
  image, reprograms INI/PLL/RF (`phy::program`), discards the old calibration
  receipt, bumps `generation` and re-enters the one-shot calibration, packet
  preparation (fresh rings, fresh MSI vector) and station publication.
- `rejoin`: after publication a supervisor watches the station; once it is
  terminal (disassociation, peer loss, FATAL interrupt, failed DMA) it resets
  into a fresh generation so the radio can be joined again. Three consecutive
  failed resets, a removed owner or a pinned generation end supervision. Every
  generation attaches to the one `wlan%d` netdev, which keeps its name and
  ifindex across reset, idle and suspend (`interface::Netdev`); control
  requests that arrive while no generation is attached wait (bounded,
  `ATTACH_WAIT_NS`) for the next one.
- `removal`: `narf_bus::register_pci_remove` for both AR9285 and AR2427 match
  names (Linux `pci.c::ath_pci_remove`). The hook marks the owner removed
  before waiting (blocking any initialization, reset or supervisor), retires
  the generation, unregisters the netdev (`interface::unpublish`, Linux
  `ieee80211_unregister_hw`), drops the controller and releases the singleton
  address only when DMA was reclaimed; otherwise the address stays quarantined.
  `narf_drivers` has no bound-driver unrecord API, so the bound record is left.

Covered by `smoke_ar9285_station_retirement_reports_exact_dma_reclamation`
(reclaimed vs wedged DCU, idempotent retire) and
`smoke_ar9285_native_device_retire_host_withdraws_generation` (standalone
generation: carrier, interface table, reserved name, late TX, DMA stop) and
`smoke_ath9k_netdev_name_and_ifindex_survive_generation_reset` (bound
generations: same name/ifindex/rings across detach+attach, a detached
generation's late carrier/TX/service pass never reaches the successor,
removal unregisters). Physical chip reset and re-association after reset are
unmeasured.

Each further ath9k part has its own EEPROM map, reset/PHY tables and
descriptor/runtime owner, described below. The Linux
`pci.c::ath_pci_id_table`/`hw.h` PCI inventory beyond AR9285/AR2427 and the
state of each row:

- `ar5416_enablement`: AR5416 PCI `0x0023` / AR5418 PCIe `0x0024`
  (AR5008 PHY ops, `eeprom_def.c`, `ar5008_initvals.h`). Legacy20 station;
  x86_64 tests pass, aarch64 pending.
- `ar9160_enablement`: AR9160 PCI `0x0027` (AR9001, `eeprom_def.c`).
  Legacy20 station; x86_64 tests pass, aarch64 pending.
- `ar9280_enablement`: AR9280 PCI `0x0029` / PCIe `0x002a` (AR9002 dual-band,
  `eeprom_def.c`, AR9280 INI). Legacy20 station; x86_64 tests pass, aarch64
  pending.
- `ar9287_enablement`: AR9287 PCI `0x002d` / PCIe `0x002e` (AR9002,
  `eeprom_9287.c`). Legacy20 station; x86_64 tests pass, aarch64 pending.
- `ar9300_enablement`: AR9380/AR9390 PCIe `0x0030` (AR9003 EDMA descriptors,
  `eeprom_9003.c`, `ar9003_2p2_initvals.h`). Legacy20 station; x86_64 tests
  pass, aarch64 pending.
- `ar9485_enablement`: AR9485 `0x0032` and AR1111 `0x0037` (AR9003). In
  progress.
- `ar9580_enablement`: AR9580 `0x0033` (AR9003). Legacy20 station; x86_64
  and aarch64 tests pass.
- `ar9462_enablement`: AR9462 `0x0034` (AR9003, BT coexistence MCI, WoW);
  ath10k rejects this ID as wrong-driver. In progress.
- `ar9565_enablement`: AR9565 `0x0036` (AR9003, MCI). In progress.

Physical acceptance is pending for every row. The AR9285 HT, BA, QoS, PS,
periodic/ANI and idle programs stay AR9285-only; the other owners run the
legacy20 station profile described with each part.

**Per-chip profile foundation (`ar9287_enablement`).** `chips.rs` decodes `AR_SREV` exactly as
`hw.c::ath9k_hw_read_revisions` (new `0xff` format: `(srev & 0xfffc0000) >> 12`
plus `AR_SREV_REVISION2`; legacy format: `MS(AR_SREV_VERSION)` plus
`AR_SREV_REVISION`) into `Chip::{Ar5416, Ar9160, Ar9280, Ar9285, Ar9287}`,
maps the `hw.h` PCI IDs `0x0023/24/27/29/2a/2b/2c/2d/2e` to those profiles
and names each family's factory map (`EepromMap`): `ar5416_eeprom_4k` at
word 64 (188 words, one chain), `ar9287_eeprom` at `AR9287_EEP_START_LOC`
128 (`SIZE_EEPROM_AR9287` = 363 words of the 727 packed bytes, two chains)
and `ar5416_eeprom_def` at word 64 (1628 words, three chains). AR9285's
`identify` now uses that decode but its register trace, 256-word window
bound, strict even/≤376-byte length rule and 1/1 chain-mask rule are
unchanged. `identity::decode_map` is the shared
`ath9k_hw_nvram_swap_data`/`_validate_checksum`/`_check_version` path for the
other maps: magic-driven word swap, EEPMISC byte order, checksum over
`min(length / 2, SIZE_EEPROM)` words (headers shorter than 32 bytes are
refused), version 14 with minor ≥ `AR5416_EEP_NO_BACK_VER`, unicast MAC and
nonzero RX/TX masks within `min(map chains, silicon chains)` (AR9287/AR9280:
up to `0x3`). `identity::identify_chip` refuses a silicon/device mismatch
before any write, then runs the same AR5008/AR9002 PCI power-on + warm reset
(`ath9k_hw_set_reset` has no branch for these parts) and reads the map
through the 2048-word `AR5416_EEPROM_OFFSET` window.

`initvals_ar9287.rs` carries the literal `ar9002_initvals.h` AR9287 1.1+
modes, common, CCK FIR (normal and channel-14 Japan), TX-gain and RX-gain
tables. `phy/ar9287.rs::prepare` requires `AR_SREV_9287_11_OR_LATER` and the
exact map length, then writes, with PHY/interrupts/RX left disabled: the
AR9002 PLL/analog-shift preamble, `ar5008_hw_process_ini` modes → RX gain →
TX gain (column 4, 2 GHz HT20) → common, the shared AR9002 channel
preparation (`phy/channel.rs::prepare_chip`, which AR9285 now calls with its
unchanged constants) with HWWAR2 additionally cleared, the factory two-chain
RX/CAL/SELFGEN masks, the CCK FIR rows instead of the `AR_PHY_CCK_TX_CTRL`
Japan bit and the AR9287 spur list offset, and finally
`eeprom_9287.c::ath9k_hw_ar9287_set_board_values` (both chains' switch,
IQ, attenuation/margin, settling, xPA timing, thresh62, the two
`AR9287_AN_RF2G3` analog banks and `AR9287_AN_TOP2` xPA bias, each analog
write followed by 100 µs). Kernel smokes:
`smoke_ath9k_chip_revisions_follow_read_revisions`,
`smoke_ath9k_ar9287_map_decode_two_chain_masks`,
`smoke_ath9k_ar9287_identify_reads_map_at_word_128`,
`smoke_ath9k_ar9287_ini_follows_linux_mode_gain_common_order` (FNV-1a
oracle over the 711 Linux INI rows), 
`smoke_ath9k_ar9287_two_chain_masks_hwwar2_and_cck_fir`,
`smoke_ath9k_ar9287_board_values_follow_eeprom_9287` and
`smoke_ath9k_ar9287_preparation_refuses_wrong_inputs`.

`phy/ar9287/power.rs` is `eeprom_9287.c::ath9k_hw_ar9287_set_txpower` for
a 20 MHz channel: CCK/OFDM/HT20 targets at `calTargetPower*` (the shared
`rates::target` interpolation), `ath9k_hw_get_scaled_power` with
`max_t(u8, antennaGainCh[0], antennaGainCh[1])` plus
`POWER_CORRECTION_FOR_TWO_CHAIN` when both TX chains are set, and the
CMP_CTL/NO_CTL walk over `ctlIndex[12]` reading
`ctlData[i].ctlEdges[ntxchains - 1]` (`rates::limit_with`/`edge_power`).
`ath9k_hw_set_ar9287_power_cal_table` writes the `xpdGain` PD gains to
`AR_PHY_TPCRG1` and, per `txMask` chain, `ar9287_eeprom_olpc_set_pdadcs`
(both chains' `0xa270`/`0xb270` OLPC enables, then the chain's `0xa398`/
`0xb398` reference power from `ar9287_eeprom_get_tx_gain_index`: the matching
pier's signed `pwrPdg[0][0]`, or the C-truncated mean of the bracketing
piers); `initPDADC` (chain 0, pier 0 `vpdPdg[0][0]`) is kept for temperature
compensation. Rate registers follow with `AR9287_PWR_TABLE_OFFSET_DB * 2`
removed and TPC disabled (`AR_PHY_POWER_TX_RATE_MAX = 63`). The whole plan is
validated before the first write; the ceiling is at most 40 half-dB, so the
six-bit fields never wrap. Closed-loop maps (`openLoopPwrCntl == 0`) are
refused: with `AR9287_PD_GAIN_ICEPTS == 1` Linux's
`ath9k_hw_fill_vpd_table` indexes `pPwrList[(u16)-1]` and
`ath9k_hw_get_gain_boundaries_pdadcs` reads past a one-entry VPD table, so
there is no defined detector table to mirror. Smokes:
`smoke_ath9k_ar9287_txpower_two_chain_open_loop_and_ctl`,
`smoke_ath9k_ar9287_txpower_one_chain_uses_first_edge_set`,
`smoke_ath9k_ar9287_txpower_refuses_before_writes`.

`calibration/ar9287.rs` is the AR9287 initial calibration owner (same
`State`/cancellation contract and parked-device preconditions as AR9285):
the signed-ceiling transmit power above, the `ar9280PciePhy` SerDes and
`AR9285_WA_DEFAULT | BIT6 | BIT7` workaround (`ar9002_hw_configpcipowersave`),
`ar5008_hw_init_bb` activation, then the non-AR9285 `ar9002_hw_init_cal`
branch: `FLTR_CAL` set, AGC `CAL` polled for `AH_WAIT_TIMEOUT`, `FLTR_CAL`
cleared (no `OFF_PWDADC` toggle on 9287 1.1+, no CLC or PA calibration).
Noise floor is `ath9k_hw_loadnf` on `AR_PHY_CCA`/`AR_PHY_CH1_CCA` for each
RX chain at the AR9287 nominal -112 (with the Linux NF stop/restart around
the load), the -50 maxCCA restore, `ath9k_hw_start_nfcal(update)` and
`ar9002_hw_do_getnf` (chain 0 always, chain 1 when receiving) sanitized to
`AR_PHY_CCA_{MIN,NOM,MAX}_GOOD_VAL_9287_2GHZ` (-127/-112/-97); a zero reading
is refused. IQ mismatch is `iq_cal_single_sample` over chains
`0..popcount(rxchainmask)` (Linux's `numChains` indexing) with every chain
validated before the first `AR_PHY_TIMING_CTRL4(i)` write and chain-0
`IQCORR_ENABLE`; ADC gain is never run (`supp_cals &= ~ADC_GAIN_CAL`) and
ADC DC (`adc_dc`, `ar9002_hw_adc_dccal_calibrate` with its u32 arithmetic)
is the HT40-only step. `olc_temp_compensation` is
`ar9287_hw_olc_temp_compensation`: PD average against `initPDADC`, scaled by
`tempSensSlope` (minor >= 2, otherwise no correction), written to both
chains' `OLPC_TEMP_COMP`, nothing written before a frame has been sent.
Smokes:
`smoke_ath9k_ar9287_calibration_two_chain_agc_nf_iq`,
`smoke_ath9k_ar9287_calibration_one_chain_leaves_chain1`,
`smoke_ath9k_ar9287_calibration_refusals`,
`smoke_ath9k_ar9287_olc_temp_compensation_follows_linux`,
`smoke_ath9k_ar9287_ht40_adc_dc_offset_correction`.

AR9287 1.3+ (`Revision::ar9287_async_fifo`, `AR_SREV_9287_13_OR_LATER`):
`phy/ar9287.rs::prepare` runs `ar9002_hw_enable_async_fifo` immediately
before the INI (`AR_MAC_PCU_ASYNC_FIFO_REG3` DATAPATH_SEL,
`AR_PHY_MODE_ASYNCFIFO`, SOFT_RESET clear then set; the later
`ar5008_hw_set_rfmode` `AR_PHY_MODE = 4` write replaces that bit exactly as
on Linux). `mac.rs` names the MAC clock: `Clock::Ofdm2g` is the unchanged
AR9285 44 MHz profile, `Clock::AsyncFifo` is `ath9k_hw_set_clockrate`'s
117 MHz with `ath9k_hw_init_global_settings`' `AR_D_GBL_IFS_EIFS_ASYNC_FIFO`
(363 us) and `AR_USEC_ASYNC_FIFO` latencies (`peer_clocked`); SIFS, slot and
the 64/48 us ACK/CTS workaround scale with the clock. `async_fifo_pcu` is
the following `ath9k_hw_reset` block (logic-analyzer DISBUG20768, AHB
custom burst 3, MISC_MODE2 AGGWEP) and `dma_txbuf` takes the chip's
`AR_PCU_TXBUF_CTRL` usable size (0x380 AR9285, 0x700 otherwise). Smokes:
`smoke_ath9k_ar9287_13_enables_async_fifo_before_ini`,
`smoke_ath9k_ar9287_async_fifo_mac_clock_and_pcu`.

`descriptor::select_chains` is `xmit.c::ath_buf_set_rate`'s chain selection
for multi-chain AR9002 parts: on 2.4 GHz `ath_txchainmask_reduction` returns
`ah->txchainmask` unchanged, encoded as `set11nChainSel` (ctl7
`AR_ChainSel0..3`) for each populated series; series-less aggregate
middle/last descriptors are untouched, masks outside 1..=3 are refused and
a one-chain mask leaves the AR9285 encoding byte-identical. Smoke:
`smoke_ath9k_two_chain_descriptor_chain_selection`.

`admission.rs` defines the AR9287 signed board admission record `N87A` v1
(format only; no record or board value is supplied or inferred). `Facts`
binds vendor/device (`0x002d`/`0x002e`), subsystem IDs, EEPROM version,
`AR_SREV` version/revision, RX/TX chain masks, MAC, the complete 726-byte
factory map, the INI write count, the 20 MHz primary and the factory
open-loop power plan at the 40 half-dB maximum into a SHA-256 request
identity, named `ath9k/ar9287-admit-v1-ch<N>-<mac>.bin`. A 128-byte record
must be signer-verified and carry `N87A`, version 1, length 128, the PCI
vendor/device, that identity, MAC, `[channel, 20, rx mask, tx mask]`, the
measured antenna gain (half-dBi, at least the factory
`max(antennaGainCh[0], antennaGainCh[1])`, at most 128) and the qualified
`powerLimit` ceiling (half-dBm, at most 40), with every reserved byte zero.
`Grant::ceiling` removes the measured antenna gain above the factory value
from the host limit and bounds it by the record ceiling; `Grant::invoke`
re-proves the record capability before each use. A missing, unsigned,
foreign or out-of-envelope record leaves the device unadmitted. Smokes:
`smoke_ath9k_ar9287_admission_record_binds_device_map_and_envelope`,
`smoke_ath9k_ar9287_unprovisioned_or_foreign_record_stays_unadmitted`.

**AR9287 native station (`ar9287_enablement`).** The MAC, packet,
station and interface owners are generic over the calibrated chip.
`mac::Profile` carries the factory masks, MAC clock and `AR_PCU_TXBUF_CTRL`
size: `Profile::AR9285` (1/1, `Clock::Ofdm2g`, 0x380) keeps
`mac::prepare` byte-identical, `Profile::ar9287` uses the factory two-chain
masks, `Clock::AsyncFifo` on 1.3+ and 0x700; `prepare_chip` runs
`async_fifo_pcu` immediately before `ath9k_hw_set_dma` as `ath9k_hw_reset`
does, and requires the retained map's rxMask/txMask (base header offsets
18/19, shared by the 4k and AR9287 maps) to equal the profile. `packet::Port`
gains `mac_clock` (used by `set_peer`) and `tx_chainmask`
(`descriptor::select_chains` on every single-descriptor submission when it
is not 1). `packet_native::Native` holds a `Calibrated::{Ar9285, Ar9287}`
profile; `Native::new_ar9287` binds the PCI ID `0x002d`/`0x002e` to the
grant's device and primary, the exact map length and masks, the factory
`rfSilent` input, the per-channel admitted mask (below) and
the open-loop rate registers `phy::ar9287::power::plan` derives at the
calibrated ceiling, which every physical readback re-checks.
`Calibrated::permitted` re-proves the host permission and, for AR9287,
the signed record (`Grant::invoke`) with `Grant::ceiling(host)` no lower
than the calibrated power. HT, BA, QoS, PS and the AR9285 periodic/ANI
receipts stay AR9285-only (no `ht::Facts`; HT40 retune requests fail
closed).

**AR9287 cold retunes.** `N87A` records are keyed per channel: the record
identity binds the channel, its factory open-loop plan at the 40 half-dB
maximum and the shared map/preparation, and the request filename names the
channel (`ar9287-admit-v1-ch<N>-<mac>.bin`). Each composition sets the
`Native` channel mask to the calibrated primary plus every channel 1..13
whose record verifies (`admitted_mask`); the INI row count is
channel-independent, so a target's expected `Prepared` is known before any
hardware write. `channels::request_geometry` routes a 20 MHz request to
`ar9287_owner::transition` when no AR9285 controller exists, so the
public multi-channel scan, restore and join-to-another-channel paths of
§3.5 are shared unchanged (AR9285 requests take the identical previous
path). `ar9287_owner::reset` holds the shared `CONTROL` mutex and, while the
requesting generation is still current: proves host permission at the
target and loads the target channel's signed record (an absent, unsigned
or foreign record never retires the current generation); retires the
station and requires the DMA-stop proof; requires bus mastering off;
discards the old calibration; repeats `identify_chip` (power-on + warm
reset, `hw.c::ath9k_hw_set_reset_reg`) and requires the identical revision,
identity and factory map; runs `phy::ar9287::prepare` at the target and
requires the record's preparation; bumps the generation and runs the same
`initialize` (calibration under the target's `Grant::ceiling`, AR9287 TX
power at the target, MAC, packet, station, publication). A failed reset
leaves a fresh un-calibrated owner; old authorities never reopen. Smoke:
`smoke_ath9k_ar9287_records_are_keyed_per_channel`.

`ar9287_owner.rs` registers `0x002d` (`ath9k-ar9287`) and `0x002e`
(`ath9k-ar9287e`) with the same singleton address reservation as AR9285.
Probe: `identity::identify_chip(Chip::Ar9287)` →
`phy::ar9287::prepare` at 2412 MHz → `admission::Facts::new` →
`Source::Registered.load`; a missing, unsigned or foreign record parks the
chip (`disable_and_sleep`), logs the request filename and refuses the bind.
Bring-up (scheduled retries on `Policy`): `calibration::ar9287` runs under
`Permission::with_ceiling(Grant::ceiling(host))` with the record and the
host permission re-checked on every poll; then `Native::new_ar9287` →
`mac::prepare_chip` → optional MSI → `Packet::prepare` → `station::Radio`
(noise seed: chain-0 sanitized NF) → `interface::publish`. Periodic
calibration: `calibration::ar9287::Periodic`, retained per generation in
`Calibrated::Ar9287`, implements `link.c::ath_ani_calibrate` without ANI
and `ar9002_calib.c::ar9002_hw_calibrate` for the 20 MHz owner. The
supervisor ticks it every 500 ms through `Station::long_calibration` →
`Packet::long_calibration` (no transmission in flight; Busy retries next
tick) → `Native` under `access` (PCI, physical readback, permission,
record). Timers start at composition (`ath_start_ani`); the NF history is
initialized at the AR9287 nominal (`ath9k_init_nfcal_hist_buffer`, no
`nf_2g.cal` on AR9002) with the init NF calibration still pending its
`ath9k_hw_getnf`, and the init IQ calibration counts as `CalValid`. While
not `caldone`, short calibrations run every `ATH_STA_SHORT_CALINTERVAL`
(1 s): `ar9002_hw_per_calibration` for `iq_cal_single_sample` (setup with
`PER_MAX_LOG_COUNT`/`CALMODE_IQ`/`DO_CAL`, one collected sample,
`ar9002_hw_iqcalibrate` per chain — a chain with zero denominators keeps
its coefficients — and chain-0 `IQCORR_ENABLE`; `AR9002_CAL_MAX_TIME`
timeout clears `DO_CAL` and waits), never while `AGC_CONTROL_NF` is set.
Every `ATH_RESTART_CALINTERVAL` (20 min) `ath9k_hw_reset_calvalid` clears
`CalValid` and restarts it. Every `ATH_LONG_CALINTERVAL` (30 s, with
`LONGCAL_PENDING` respin) or with `NFCAL_PENDING`: `ath9k_hw_getnf`
(`do_getnf`, `nf_sanitize` with the -127/-112/-97 AR9287 limits, the
five-entry history with `invalidNFcount`, median `privNF`, `limit->max`
clamp), `ath9k_hw_loadnf` (privNF per receiving chain, 22.2 ms load wait,
-50 maxCCA restore) and on long calibration `ath9k_hw_start_nfcal(false)`
plus `ar9287_hw_olc_temp_compensation`. A NF load timeout (Linux
`-ETIMEDOUT` → `ath9k_queue_reset(RESET_TYPE_CALIBRATION)`) or any other
calibration failure fails the station, so the supervisor's generation
reset follows. ANI (`ath9k_hw_ani_monitor`) is not run. PA offset
calibration is AR9285/AR9271-only on Linux and ADC DC is an HT40
per-calibration, so neither runs on this 20 MHz owner. Remove (under
`CONTROL`) retires the station, proves DMA stopped and only then releases
the address. Generation reset: the supervisor polls every 500 ms as the
AR9285 one does and, once the published generation is terminal,
runs `ar9287_owner::reset` at the retained primary (bounded to three
failures; `DeviceGone`/`BadState` stop it; a pinned or removed owner is
never followed). System suspend takes `CONTROL` (Busy while a reset is in
flight), retires the station and FULL_SLEEPs the chip; `pm_resume`
(`pci.c::ath_pci_resume`) re-disables PCI RETRY_TIMEOUT (config 0x41) and
spawns the same reset, which republishes a fresh generation. Smokes:
`smoke_ath9k_ar9287_mac_profile_two_chain_async_fifo`,
`smoke_ath9k_ar9287_periodic_nf_history_and_iq_restart`,
`smoke_ath9k_ar9287_periodic_nf_load_timeout_requests_reset`,
`smoke_ath9k_ar9287_native_profile_binds_admission_and_chains`.

Known AR9287 gaps: ANI is not run; the probe requires the channel-1
record as the initial primary; HT20/HT40 TX power and every HT owner are out of scope as for
the AR9285 legacy base; closed-loop maps stay refused. The AR9287 smokes
pass on x86_64; aarch64 execution is pending. No physical AR9287 receipt
exists.

**AR9280 dual-band profile (`ar9280_enablement`).** AR9280 (`0x0029` PCI,
`0x002a` PCIe; `AR_SREV_9280_20` is any macVersion 0x80) reads the
three-chain-capable `ar5416_eeprom_def` map at word 64 (1628 words,
checksum over `min(length / 2, 1628)`) with RX/TX masks bounded by the
two-chain silicon (`identity_chip(Chip::Ar9280)`). `initvals_ar9280.rs`
carries the literal `ar9002_initvals.h` AR9280_2 modes, common, 5 GHz fast
clock, the three RX gain tables and both TX gain tables. `phy/ar9280.rs`
selects them as `ar9002_hw.c` does: RX gain by `rxGainType` from minor 17
(1 = 13 dB, 0 = 23 dB backoff, else original), TX gain high-power for
`txGainType == 1` from minor 19 (else original); modes column 1 (5 GHz HT20)
or 4 (2 GHz HT20), then RX gain, TX gain, common and, on 5 GHz
(`ATH9K_HW_CAP_FASTCLOCK` is always set for AR9280, so every 5 GHz channel is
`IS_CHAN_A_FAST_CLOCK`), the fast-clock table column 1. The PCI part with
minor > 0x0a and `pwdclkind == 0` clears `AR_AN_TOP2_PWDCLKIND` in the modes
row (`need_an_top2_fixup`). `prepare` refuses a band the map's
`opCapFlags` does not enable (`AR5416_OPFLAGS_11G`/`_11A`), channels outside
the 2.4 GHz 1..13 and 5 GHz 36..64/100..144/149..165 20 MHz sets, and
open-loop maps (`EEP_OL_PWRCTRL` from minor 19: this port follows the
closed-loop def path only). The shared AR9002 channel preparation is
`phy/channel.rs::prepare_tune` over `Tune::{Two, Five}`; 2.4 GHz is the
unchanged `prepare_chip` trace, 5 GHz writes `AR_PHY_MODE` OFDM |
DYNAMIC | DYN_CCK_DISABLE (fast clock), leaves `AR_PHY_CCK_TX_CTRL` alone,
programs `ar9002_hw_set_channel`'s 5 GHz synthesizer (`EEP_FRAC_N_5G` from
minor 22: integer `refDivA = 24 >> aModeRefSel` with `aModeRefSel` 3/2 for
20/10 MHz-aligned centers, otherwise fractional `CHANSEL_5G` after the
`AR_AN_SYNTH9_REFDIVA = 1` analog write) and runs `ar9002_hw_spur_mitigate`
against `modalHeader[0].spurChans` with `AR_BASE_FREQ_5GHZ` and denominator
40. The PLL stays 5/0x2c on both bands (fast clock). Board values are
`eeprom_def.c::ath9k_hw_def_set_board_values` from `modalHeader[IS_CHAN_2GHZ]`
for chains 0 and 1: `antCtrlCommon & 0xffff`, per-chain switch/IQ, the
minor-3 `txRxAttenCh`/XATTEN1/XATTEN2 fields (default attenuation 23/44
below), OB/DB on `AR_AN_RF2G1_CH0/1` or `AR_AN_RF5G1_CH0/1`, `AR_AN_TOP2`
xPA bias and LOCALBIAS, `FORCE_XPA_CFG`, settling, ADC size, xPA timing,
`TX_END_TO_A2_RX_ON`, thresh62, the minor-2 `RF_CTL2` timings, minor-3 HT40
settle, minor-19 CCK DAC scale and the minor-20 `DACIPMODE` (0 on 5 GHz with
`dacHiPwrMode_5G`), TX clip and desired CCK scale. Smokes:
`smoke_ath9k_ar9280_identify_reads_def_map_two_chains`,
`smoke_ath9k_ar9280_ini_follows_linux_band_and_gain_selection` (FNV-1a
oracles over the 547/560 selected Linux rows),
`smoke_ath9k_ar9280_5ghz_synth_rfmode_and_spur_band`,
`smoke_ath9k_ar9280_board_values_follow_eeprom_def`,
`smoke_ath9k_ar9280_preparation_refuses_wrong_inputs`.

`phy/ar9280/power.rs` is `eeprom_def.c::ath9k_hw_def_set_txpower` for a
20 MHz channel in either band, closed-loop only. Per-rate table
(`ath9k_hw_set_def_power_per_rate_table`): 2.4 GHz CCK (3 rows), OFDM and
HT20 (4 rows each), 5 GHz OFDM and HT20 (8 rows each) through
`ath9k_hw_get_legacy_target_powers`/`_get_target_powers` with
`ath9k_hw_fbin2freq` per band; `ath9k_hw_get_scaled_power` with
`EEP_ANTENNA_GAIN_2G/5G` (max over all three map entries) plus
`POWER_CORRECTION_FOR_TWO_CHAIN`; the CTL walk over the 24 `ctlIndex`
entries on `ctlEdges[ntxchains - 1]` (8 edges, `ath9k_hw_get_max_edge_power`)
for `CTL_11B`/`CTL_11G`/`CTL_2GHT20` or `CTL_11A`/`CTL_5GHT20` under the
band's `ath_regd_get_band_ctl` (`rates::initial_ctl_5ghz` for 5 GHz). Power
calibration (`ath9k_hw_set_def_power_cal_table`): `xpdGain` PD gains to
`AR_PHY_TPCRG1`, `pdGainOverlap` (live `AR_PHY_TPCRG5` below minor 2) and,
per `txMask` chain, `ath9k_hw_get_gain_boundaries_pdadcs` over the band's
piers (`AR9280_20_OR_LATER` first-gain start, unused boundaries filled with
the last one), `ath9k_change_gain_boundary_setting` and
`ath9k_adjust_pdadc_values` for `pwr_table_offset` (minor 21, else
`AR5416_PWR_TABLE_OFFSET_DB`), written as `AR_PHY_TPCRG5 + chain` and the 32
PDADC words. Rate registers follow with `pwr_table_offset * 2` removed (no
CCK registers on 5 GHz), `AR_PHY_POWER_TX_SUB` from
`pwrDecreaseFor2Chain/3Chain` and TPC disabled. The plan is validated before
the first write; a `pwr_table_offset` below -5 or a 128+ entry shift (Linux
indexes outside `pdadcValues`), a rate that would wrap the six-bit
`ATH9K_POW_SM` field, empty target lists and open-loop maps are refused.
Smokes:
`smoke_ath9k_ar9280_txpower_two_chain_closed_loop_2ghz`,
`smoke_ath9k_ar9280_txpower_5ghz_one_chain_and_table_offset`,
`smoke_ath9k_ar9280_txpower_refuses_before_writes`.

`calibration/ar9280.rs` is the AR9280 initial calibration for a 20 MHz
channel in either band (`Calibration::run(identity, image, tune, rx mask,
aspm, permission)`): the tune must be the permission's center and the RX mask
a non-empty subset of the identity's two chains. It runs
`phy::ar9280::power::program` (validated before writes), then
`ar9002_hw_configpcipowersave(false)` only when `aspm` (Linux
`ah->aspm_enabled`: the PCIe `0x002a` part with upstream ASPM; the PCI
`0x0029` part has no SerDes write, `ath9k_hw_disablepcie` being AR5416-only):
`iniPcieSerdes` (`ar9280PciePhy_clkreq_always_on_L1_9280`), `AR_WA =
AR9280_WA_DEFAULT & ~AR_WA_D3_L1_DISABLE` (0x0040073b, no bits 6/7, which
are AR9285/AR9287-only) and `AR_PCIE_PM_CTRL_ENA`; the D3 path
(`pcie_pm::configure_ar9280(.., true)`) clears bits 6/7 and sets
`AR_WA_BIT22`. PHY activation waits `RX_DELAY / 10 + 100` us (OFDM in both
bands). `ar9002_hw_init_cal` for AR9280 2.0 (below AR9287 1.1) clears
`AR_PHY_ADC_CTL_OFF_PWDADC` and sets `FLTR_CAL` around the AGC offset
calibration, then restores both; no CLC and no PA calibration (AR9285/AR9271
only). NF: `ath9k_hw_loadnf` from the band nominal, the -50 maxCCA restore,
`ath9k_hw_start_nfcal` and `ath9k_hw_nf_sanitize` with
`ar9002_hw_set_nf_limits` for AR9280 (2.4 GHz -127/-112/-97, 5 GHz
-122/-112/-102; the def map has no `nf_*g.cal`, so the history starts at the
nominal). IQ: `iq_cal_single_sample` (`ar9002_hw_init_cal_settings` from
9280 2.0) over chains `0..numChains` with the AR9280 `AR_SREV` version for
the all-ones identity check. ADC gain and ADC DC are in `supp_cals` but
`ar9002_hw_is_cal_supported` runs them on HT40 only, so neither runs here;
`ar9280_hw_olc_temp_compensation` is `OLC_FOR_AR9280_20_LATER` (open-loop,
refused). `calibration::ar9280::periodic` is the AR9287 periodic owner
(`ar9002_hw_calibrate` + `ath_ani_calibrate` without ANI) with the report
band's limits, the AR9280 version and no temperature step.
`Permission::from_domain_dual` adds the 5 GHz 20 MHz channels of
`phy::ar9280::channel_5ghz` under the same span rule, so DFS, NO_IR and
indoor-only rules refuse the channel. Smokes:
`smoke_ath9k_ar9280_calibration_pwdadc_agc_two_chain_2ghz`,
`smoke_ath9k_ar9280_calibration_5ghz_limits_and_pcie_workaround`,
`smoke_ath9k_ar9280_calibration_refuses_before_writes`,
`smoke_ath9k_ar9280_dual_band_permission_refuses_dfs_and_no_ir`.

AR9280 MAC profile: `mac::Profile::ar9280(rx, tx, five_ghz)` binds the def
map's base-header rxMask/txMask (offsets 18/19, shared with the 4k/AR9287
maps), `AR_PCU_TXBUF_CTRL_USABLE_SIZE` 0x700 and the band's clock:
`Clock::Ofdm2g` on 2.4 GHz and `Clock::Fast5g` on 5 GHz
(`ath9k_hw_set_clockrate` with `ATH9K_HW_CAP_FASTCLOCK`: 44 MHz).
`peer_clocked` follows `ath9k_hw_init_global_settings` at full rate: SIFS
16 us on 5 GHz (10 on 2.4), the slot (5 GHz accepts only the 9 us short
slot), ACK/CTS timeouts `slot + SIFS` on 5 GHz (the 64/48 us workaround is
2 GHz-only) and `AR_USEC_USEC = clockrate - 1`; the USEC latencies (the
fast-clock INI carries `rx_lat` 41) and EIFS stay as the INI wrote them,
exactly as Linux reads them back. The 5 GHz values equal the
`ar9280Modes_fast_clock_9280_2` 5G_HT20 rows (0x268, 0x18c, 0x044c044c).
Smoke:
`smoke_ath9k_ar9280_mac_profile_5ghz_fast_clock_sifs`.

AR9280 admission (`admission::Facts::new_ar9280`): no AR9280 board has been
measured in this tree, so each channel needs a signed `N80A` v1 record with
the `N87A` layout (length 128, PCI vendor/device `0x0029`/`0x002a`, identity,
MAC, `[channel, 20, rx mask, tx mask]`, measured antenna gain in half-dBi at
least the factory `EEP_ANTENNA_GAIN_2G/5G` — max of the band's three
`antennaGainCh` — and at most 128, conducted ceiling at most 40 half-dBm,
reserved bytes zero). The channel byte is the IEEE number (2.4 GHz 1..13,
5 GHz 36..165; disjoint). The identity hashes the PCI IDs, revision, EEPROM
version, INI row count, frequency, band, masks, MAC, the whole def map and
the closed-loop def plan at 40 half-dB (PD gains, per-chain TPCRG5 + PDADC,
rate registers; `overlap` is the live TPCRG5 overlap below minor 2). The
request filename is `ath9k/ar9280-admit-v1-ch<N>-<mac>.bin`. Format only:
no record or board value is supplied. 5 GHz DFS/NO_IR/indoor channels never
reach a record: `Permission::from_domain_dual` refuses them first. Smoke:
`smoke_ath9k_ar9280_admission_records_bind_band_channel_and_magic`.

**AR9280 dual-band native station (`ar9280_enablement`).** Channel
plumbing: `channel_width::Geometry::from_frequency_dual` adds the 20 MHz
5 GHz primaries of `phy::ar9280::channel_5ghz` (`primary` is the IEEE
channel, `control() = 5000 + 5 * primary`; `Geometry::new` and every HT40
constructor stay 2.4 GHz). `Port::channel_mask` is a `u64` over
`channels::bit`: 2.4 GHz channel `n` is bit `n - 1` (the unchanged
AR9285/AR9287 mask) and the 25 5 GHz channels (36..64, 100..144, 149..165)
are bits 13..37 (`CHANNEL_BITS` 38). `channels::channel`/`frequency`
number both bands; interface scan, `set_config`, retune and
`get_wireless_info` (a 5000 MHz band appears only when the mask has a
5 GHz bit) use `channels::admits` and the dual-band host permission
(`Permission::from_domain_dual`, so DFS, NO_IR and indoor-only channels are
never offered). AR9285 and AR9287 retunes refuse a 5 GHz geometry. On
5 GHz a probe request carries the eight OFDM rates and no DS Parameter Set
(`mac80211 ieee80211_build_preq_ies_band`) and goes out at 6 Mbps
(`rates::BITRATES[4]`); 2.4 GHz probes are unchanged.

`ar9280_owner.rs` registers `0x0029` (`ath9k-ar9280`) and `0x002a`
(`ath9k-ar9280e`) with the shared singleton address reservation. Probe:
`aspm` = PCIe part with upstream ASPM (`pcie_pm::enabled`,
`ath_pci_aspm_init`) → `identity::identify_chip(Chip::Ar9280)` (power-on,
then the `ATH9K_RESET_COLD` `ath9k_hw_set_reset` that
`hw.c::ath9k_hw_chip_reset` selects for a closed-loop AR9280:
`AR_RTC_RC = WARM | COLD`) → `phy::ar9280::prepare` at 2412 MHz → the live
`AR_PHY_TPCRG5` overlap (bits 0..3, read only below EEPROM minor 2,
`ath9k_hw_def_set_power_cal_table`) → `admission::Facts::new_ar9280` →
`Source::Registered.load`; a missing, unsigned or foreign channel-1 record
parks the chip and refuses the bind. Bring-up (scheduled `Policy`
retries): `calibration::ar9280` under
`Permission::from_domain_dual(..).with_ceiling(Grant::ceiling(host))`, with
`Permission::current_dual_in` and `Grant::invoke` re-checked on every poll;
then `Native::new_ar9280` → `mac::prepare_chip` (profile
`mac::Profile::ar9280(rx, tx, tune.is_5ghz())`, so `Clock::Fast5g` on
5 GHz) → optional MSI → `Packet::prepare` → `station::Radio` →
`interface::publish`. `packet_native::Calibrated::Ar9280` retains the
report, the signed grant, the profile, the prepared `Tune`, the map and
`calibration::ar9280::periodic`; `Native::new_ar9280` binds the PCI ID to
the grant's device and primary, the tune/band to the report, the def map's
rxMask/txMask to the profile and identity, the band's MAC clock, a mask
inside `CHANNEL_BITS` that names the primary, and retains the closed-loop
rate registers `phy::ar9280::power::plan` derives at the calibrated ceiling
and overlap (`InstalledPower::Rates`). Every access re-proves the PCI
capability, `Calibrated::permitted` (`from_domain_dual` +
`Grant::invoke` + `Permission::allows_ar9280`), the synthesizer
(`AR_PHY_SYNTH_CONTROL` from `phy::synth_5ghz` on 5 GHz, the 2.4 GHz
formula otherwise), `AR_PHY_TURBO` and the rate registers. `mac_clock`,
`tx_chainmask` and `long_calibration` are shared with AR9287.

Retunes: `channels::request_geometry` routes a 20 MHz request in either
band to `ar9280_owner::transition` when no AR9285 controller exists
(HT40 fails closed). `ar9280_owner::reset` (under `CONTROL`, while the
requesting generation is current) proves the dual-band permission at the
target and loads the target's own `N80A` record before retiring the
station; requires the DMA-stop proof and bus mastering off; repeats
`identify_chip` (power-on + COLD) with identical revision, identity and
map; runs `phy::ar9280::prepare` at the target and requires the record's
preparation (`tune`, `ini_rows`) and the probe's live TPCRG5 overlap; then
bumps the generation and runs the same `initialize`. Every retune,
recovery and resume is this cold reset: Linux `ath9k_hw_do_fastcc`
refuses the PCI AR9280 and this owner uses no fast channel change for
either part. The mask (`admitted_mask`) is the primary plus every 2.4 GHz
and 5 GHz primary the map's `opCapFlags` enables whose record verifies.
Linux `serialize_regmode` (`SER_REG_MODE_ON` for the non-PCIe `0x0029`
part on SMP, `hw.c::ath9k_hw_init_config`) is met structurally: every BAR
access of a generation runs under `CONTROL` or the station mutex and the
MSI handler never touches the BAR. Supervisor, periodic calibration
(AR9002 `ar9002_hw_calibrate` with the band's NF limits, no temperature
step) and remove follow the AR9287 owner. Suspend retires the station,
then `identity::sleep_ar9280`: COLD reset, `pcie_pm::configure_ar9280(..,
true)` (D3 word, ASPM parts only; `ath9k_stop` →
`ath9k_hw_configpcipowersave(ah, true)`) and FULL_SLEEP; resume
(`ath_pci_resume`) re-disables RETRY_TIMEOUT and spawns the reset.
Smokes:
`smoke_ath9k_ar9280_native_profile_binds_band_admission_and_chains`,
`smoke_ath9k_dual_band_channel_bits_roundtrip`.

Known AR9280 gaps: no AR9280 board has been measured, so no `N80A` record
exists in-tree and every probe stays unadmitted until one is provisioned;
the probe requires the channel-1 record as the initial primary (a
5 GHz-only map cannot bind); ANI is not run; HT20/HT40 TX power and every
HT owner are out of scope; open-loop maps stay refused; DFS, NO_IR and
indoor-only channels are refused (no radar detection or passive-only
handling). The AR9280 smokes pass on x86_64; aarch64 execution is pending.
No physical AR9280 receipt exists.

**AR5008 PHY preparation (`ar9160_enablement`, `ar5416_enablement`).**
AR5416 PCI `0x0023` / AR5418 PCIe `0x0024` (macVersion 0xd / 0xc, legacy
`AR_SREV` format) and AR9160 `0x0027` (macVersion 0x40) read the
`ar5416_eeprom_def` map (three silicon chains, masks up to 0x7).
`initvals_ar5008.rs` carries the literal `ar5008_initvals.h` /
`ar9001_initvals.h` tables and the `ar5008_phy.c` static analog banks;
`phy/ar5008.rs::tables` selects them as `ar9002_hw_init_mode_regs` does
(AR9160: `ar5416Modes_9160`, `ar5416Common_9160`, `ar5416Addac_9160_1_1` on
rev 1 else `ar5416Addac_9160`, `ar5416Bank6TPC_9100`; AR5416: `ar5416Modes`,
`ar5416Common`, `ar5416Addac` with the CLKDRV row 31 zeroed below 2.2,
`ar5416Bank6TPC`; both `ar5416BB_RfGain`). `phy/ar5008.rs::prepare` follows
`ath9k_hw_reset` with PHY, interrupts and RX disabled: the PLL
(`ar9160_hw_compute_pll_control` REFDIV 5 / DIV 0x58 or 0x50,
`ar5008_hw_compute_pll_control` REFDIV_5 | DIV2 | 0xb or 0xa), then
`ar5008_hw_process_ini`: analog shift, ADDAC through
`ath9k_hw_def_set_addac` (AR9160, minor >= 7: `xpaBiasLvl` or the
`xpaBiasLvlFreq` bin into row 7 (2 GHz) / row 6 (5 GHz); `phy::ar5008::Addac`
is the device-lifetime `iniAddac` copy, so a band change keeps the other
band's patch exactly as Linux's in-place edit does), modes column 1/4,
common, `BB_RfGain` column 1/2, `ar5008_hw_override_ini` (no MISC_MODE2,
BB clock gating off at `0x9e2c`, AR9160 `AR_PHY_RIFS_INIT_DELAY` cleared),
`ar5008_hw_set_channel_regs` (HT20 `AR_PHY_TURBO` 0x3c0, `AR_2040_MODE` 0),
`ar5008_hw_init_chain_masks` (masks 1/2/3/5/7 program RX/CAL; 0x5 sets
`AR_PHY_SWAP_ALT_CHAIN`) and `ar5008_hw_set_rf_regs` (Bank 6 from the INI
column with minor >= 2 OB/DB swizzled by `ar5008_hw_phy_modify_rx_buffer`
at bits 197/194 or 203/200; banks 0, 1, 2, 3, 6, 7). Then
`ar5008_hw_set_rfmode` (2 GHz DYNAMIC | RF2GHZ, 5 GHz OFDM | RF5GHZ; no fast
clock on these parts), delta slope, `ar5008_hw_spur_mitigate` (first
`spurChans` entry within +-9.5 MHz, 440/400 denominators, the shared
`ar5008_hw_cmn_spur_mitigate` masks), the non-AR9280
`ath9k_hw_def_set_board_values` (all three chains, `regChainOffset` swap for
mask 0x5, `BSW_MARGIN`/`BSW_ATTEN`, `RXGAIN_TXRX_ATTEN`, `RXTX_MARGIN`, PGA
size, AR5416 `THRESH62` fields) and `ar5008_hw_set_channel`: the CCK Japan
bit, AR5416's `ar5008_hw_force_bias` Bank 6 rewrite on 2.4 GHz and the
`AR_PHY(0x37)` AR2133/AR5133 synthesizer word (AR9160 refsel 2 for 10 MHz
centers). `ath9k_hw_apply_txpower` is the separate power plan. Open-loop
maps, bands the map's `opCapFlags` do not enable and device/silicon
mismatches are refused before any write. Smokes:
`smoke_ath9k_ar5008_ini_follows_linux_revision_tables` (FNV-1a oracles over
the 534/538 selected Linux rows),
`smoke_ath9k_ar5008_rf_banks_synth_and_force_bias`,
`smoke_ath9k_ar5008_board_values_three_chain_swap`,
`smoke_ath9k_ar9160_addac_bias_persists_across_bands`,
`smoke_ath9k_ar5008_preparation_refuses_wrong_inputs`.

AR5008 identification (`identity::identify_ar5008`) follows `ath9k_hw_init`:
the `AR_SREV` decode must match the device ID's chip before any write; then
power-on + WARM reset (below AR9280 `ath9k_hw_chip_reset` selects WARM
unless the chip was in FULL_SLEEP or TX/RX ran, cases the preceding
power-on reset subsumes), `ath9k_hw_disablepcie` for the PCI AR5416 (macVersion 0xd; the
legacy format makes only 0xc `is_pciexpress`: nine `AR_PCIE_SERDES` words
and `AR_PCIE_SERDES2 = 0`), `ar9002_hw_rf_claim` (`AR_PHY(0x36)` /
`AR_PHY(0x20)` radio-revision strobe, `AR_PHY(256)` nibble swap + bit
reverse; major 0 reads as AR5133, AR5133/AR5122/AR2133/AR2122 accepted,
others refused before the map is read), the def map at word 64, and the
`ath9k_hw_fill_cap_info` chain masks: the CB71 rule for `0x0023` without
`AR5416_OPFLAGS_11A` (GPIO 0 in `AR_GPIO_IN_OUT` high: RX 0x5, else 0x7)
and `fixup_chainmask` against the three chains. The retained map is not
rewritten; `Identity` carries the effective masks. `ath9k_hw_chip_test` is
not run (as for the other non-AR9285 parts). `identity::sleep_ar5008`
(the MMIO wrapper of `sleep_ar5008_io`) is `ath_pci_suspend` for these
parts: the `hw.c::ath9k_hw_disable` COLD reset (unconditional on every
chip), `pcie_pm::configure_ar5008(.., true)` (`ath9k_stop` →
`ath9k_hw_configpcipowersave(ah, true)`, gated by `aspm_enabled`, so only an
ASPM AR5418 writes the D3 word) and FULL_SLEEP that, on AR5416, leaves the
RTC out of reset (`ath9k_set_power_sleep`).
Smokes:
`smoke_ath9k_ar5008_identify_radio_pcie_and_cb71_masks`,
`smoke_ath9k_ar5416_full_sleep_keeps_rtc_out_of_reset`.

AR5008 TX power: `phy::ar9280::power::plan_chip`/`program_chip` are the
shared `eeprom_def.c::ath9k_hw_def_set_txpower` (closed loop, 20 MHz) for
`Chip::Ar9280` (unchanged through `plan`/`program`) and the AR5008-PHY
`Chip::Ar5416`/`Chip::Ar9160`: up to three `txMask` chains
(`calPierData*[i]`, `ctlEdges[ntxchains - 1]` up to index 2),
`POWER_CORRECTION_FOR_THREE_CHAIN` (10) in `ath9k_hw_get_scaled_power` and
the matching `INCREASE_MAXPOW_BY_THREE_CHAIN`, the first PD gain starting at
0 (`ath9k_hw_get_gain_boundaries_pdadcs` below AR9280_20), no
`ath9k_change_gain_boundary_setting` / `ath9k_adjust_pdadc_values` (the
gain boundaries keep their computed values, the PDADC table is not
realigned) and no `pwr_table_offset` removal from the rate registers.
`program_chip` writes each chain's `AR_PHY_TPCRG5` + PDADC at
`regChainOffset` (chains 1 and 2 swap to `+0x2000`/`+0x1000` when the
effective RX or TX mask is 0x5). Smoke:
`smoke_ath9k_ar5008_txpower_three_chain_closed_loop`.

AR5008 calibration (`calibration::ar5008`): `ar9002_hw_init_cal` below
AR9280_20 is the plain AGC offset calibration (`AR_PHY_AGC_CONTROL |= CAL`,
no `FLTR_CAL`, no `OFF_PWDADC`), after `power::program_chip` for the chip and
`pcie_pm::configure_ar5008` (`ath9k_start` → `ath9k_hw_configpcipowersave`,
which is gated only by `aspm_enabled`, i.e. the PCIe AR5418 `0x0024` with
upstream ASPM: the nine pre-AR9280 `AR_PCIE_SERDES` words, `SERDES2 = 0`,
`AR_WA_DEFAULT` 0x73f and `AR_PCIE_PM_CTRL_ENA`; D3 clears `PM_CTRL_ENA`
and writes the live `AR_WA` back with no chip-specific bits). The noise
floor is `ar5008_hw_do_getnf` over the three control chains
(`AR_PHY_MINCCA_PWR` bits 19..27 of `0x9864`/`0xa864`/`0xb864`) with
`ar5008_hw_set_nf_limits` (2 GHz -100/-90/-80, 5 GHz -110/-100/-90 as
min/nominal/max); load and history follow the RX mask bits. AR5416 has
`supp_cals = 0` (no list, no IQ; `ath9k_hw_reset_calvalid` returns early).
AR9160 runs `iq_cal_multi_sample`: `MAX_CAL_SAMPLES` (64, `calib.h`)
samples at `PER_MIN_LOG_COUNT` (2), each `ar9002_hw_iqcal_collect` adding
all three chains' `CAL_MEAS_0..2` into wrapping u32 totals, then
`ar9002_hw_iqcalibrate` over `numChains = popcount(rxchainmask)` (so a 0x5
mask corrects chains 0 and 1, as Linux does) and chain-0 `IQCORR_ENABLE`.
The initial run collects all 64 samples inside one `AR9002_CAL_MAX_TIME`;
`calibration::ar5008::Periodic` (three-chain NF history, AR9160 IQ entry
with per-tick collection and the 30 s timeout) is the `ar9002_hw_calibrate`
state machine. ADC gain/DC are HT40-only and never run. The AR9287/AR9280
single-sample paths are unchanged. Smokes:
`smoke_ath9k_ar5416_calibration_plain_agc_three_chain_nf_no_iq`,
`smoke_ath9k_ar9160_calibration_multi_sample_iq_numchains`,
`smoke_ath9k_ar9160_periodic_iq_collects_sixty_four_samples`,
`smoke_ath9k_ar5008_calibration_refuses_and_aspm_serdes`.

AR5008 MAC profile: `mac::Profile::ar5008(rx, tx, five_ghz, ar9160,
cb71)`. These parts lack `ATH9K_HW_CAP_FASTCLOCK` (AR9280_20+ only), so
5 GHz is `mac::Clock::Ofdm5g`, `ATH9K_CLOCK_RATE_5GHZ_OFDM` (40 MHz: SIFS
16, slot 9, ACK/CTS slot + SIFS, `AR_USEC_USEC` 39; USEC latencies and EIFS
stay as the INI left them); 2.4 GHz is the 44 MHz OFDM clock;
`AR_PCU_TXBUF_CTRL` 0x700. `ath9k_hw_init_mfp` is per generation
(`mac::Mfp`): AR9280+ `AR_AES_MUTE_MASK1` 0xc7ff (unchanged), AR9160
`AR_PCU_MISC_MODE2` clear `MGMT_CRYPTO_ENABLE` / set
`NO_CRYPTO_FOR_NON_DATA_PKT`, AR5416 none. `mac::Masks::ThreeChain`
binds the effective masks to the retained map as `ath9k_hw_fill_cap_info`
+ `fixup_chainmask` do: TX = fixup(map `txMask`), RX = fixup(map `rxMask`)
or, for CB71 (`0x0023` without `AR5416_OPFLAGS_11A`; refused for a map
with 11a), fixup of the live GPIO 0 strap (`AR_GPIO_IN_OUT` bit 14: 0x5,
else 0x7) — so a CB71 effective 0x5 against a map `rxMask` of 0x7 is
accepted and the map is never rewritten. The two-chain profiles keep
`Masks::Factory` (map masks == effective, 1..=3) byte-identically.
`descriptor::select_chains` accepts TX masks 1..=7 (`AR_ChainSel` is three
bits; the APM reduction is AR9003-only). Smoke:
`smoke_ath9k_ar5008_mac_profile_5ghz_clock_mfp_and_cb71_masks`; the
descriptor smoke now covers mask 7.

AR5008 admission records (format only): `admission::Facts::new_ar5008`
keeps the 128-byte `N87A`/`N80A` layout with magic `N54A` (AR5416 `0x0023`
/ AR5418 `0x0024`) or `N60A` (AR9160 `0x0027`), the IEEE channel byte of
either band, and the effective (fixup / CB71) RX/TX masks (1..=7) in bytes
56/57. The identity hashes the magic, PCI IDs, EEPROM version, the
`phy::ar5008::prepare` row count, frequency, `AR_SREV` version/rev, the
`ar9002_hw_rf_claim` radio revision, the masks, band, MAC, the whole def
map and the chip's `plan_chip` closed-loop plan at 40 half-dB. Filename
`ath9k/ar5416-admit-v1-ch<N>-<mac>.bin` / `ath9k/ar9160-admit-v1-...`. No
record or board value is supplied. Smoke:
`smoke_ath9k_ar5008_admission_records_bind_chip_masks_and_channel`.

**AR5416/AR5418/AR9160 native station (`ar5416_enablement`,
`ar9160_enablement`).** `ar5008_owner.rs` registers `0x0023`
(`ath9k-ar5416`), `0x0024` (`ath9k-ar5418`) and `0x0027` (`ath9k-ar9160`)
with the shared singleton address reservation and the `ath9k-ar5008`
device-PM hooks. Probe: `aspm` = the PCIe AR5418 with upstream ASPM
(`pcie_pm::enabled`, `ath_pci_aspm_init`) → `identity::identify_ar5008`
(power-on + WARM, `ath9k_hw_disablepcie`, `ar9002_hw_rf_claim`, def map,
effective fixup/CB71 masks) → `phy::ar5008::Addac::new` (the
device-lifetime `iniAddac` copy) → `phy::ar5008::prepare` at the initial
primary (channel 1 when the map has `AR5416_OPFLAGS_11G`, else channel 36)
→ the live `AR_PHY_TPCRG5` overlap below minor 2 →
`admission::Facts::new_ar5008` (radio revision, effective masks) →
`Source::Registered.load`; a missing, unsigned or foreign `N54A`/`N60A`
record parks the chip (`identity::sleep_ar5008`, no ASPM word) and refuses
the bind. Bring-up (scheduled `Policy` retries): `calibration::ar5008`
under `Permission::from_domain_dual(..).with_ceiling(Grant::ceiling(host))`
with `current_dual_in` and `Grant::invoke` re-checked every poll; then
`Native::new_ar5008` → `mac::prepare_chip` (profile `mac::Profile::ar5008(rx,
tx, tune.is_5ghz(), chip == Ar9160, cb71)`, `cb71 = device == 0x0023 &&
image[6] & AR5416_OPFLAGS_11A == 0`, so the live GPIO 0 strap is re-proved
against the effective RX mask) → optional MSI → `Packet::prepare` →
`station::Radio` → `interface::publish`.

`packet_native::Calibrated::Ar5008` retains the report, the signed grant,
the profile and `calibration::ar5008::Periodic`; `Native::new_ar5008` binds
the PCI ID to the grant's device and primary and to the report's chip, the
tune/band to the report, the identity's effective masks to the profile and
the report, `Masks::ThreeChain { cb71 }`, the generation's `Mfp` (AR9160
`MiscMode2`, AR5416 none), the band's MAC clock (`Ofdm5g` on 5 GHz), a mask
inside `CHANNEL_BITS` that names the primary, and retains the three-chain
closed-loop rate registers `power::plan_chip` derives at the calibrated
ceiling and overlap. Every access re-proves the PCI capability,
`Calibrated::permitted` (`from_domain_dual` + `Grant::invoke` +
`Permission::allows_ar5008`), `AR_PHY_TURBO` and the rate registers. There
is no synthesizer readback for these parts: the AR5008 PHY has no
`AR_PHY_SYNTH_CONTROL` and `ar5008_hw_set_channel` programs the AR2133/AR5133
through the `AR_PHY(0x37)` serial write port, which Linux never reads.
`long_calibration` ticks `calibration::ar5008::Periodic` (no temperature
delta). The mask (`admitted_mask`) is the primary plus every primary of the
bands the map's `opCapFlags` enable (`phy::ar5008::tune`) whose record
verifies; `channels::request_geometry` routes a 20 MHz request to
`ar5008_owner::transition` after the AR9280 owner (HT40 fails closed).

Retunes, recovery and resume (`ar5008_owner::reset`, under `CONTROL`, while
the requesting generation is current) prove the dual-band permission at the
target and load its own record before retiring the station; require the
DMA-stop proof and bus mastering off; repeat `identify_ar5008` (power-on +
the WARM reset `hw.c::ath9k_hw_chip_reset` selects below AR9280 with TX/RX
stopped; its `chip_fullsleep` COLD branch after resume is subsumed by the
power-on reset) with identical revision, radio, identity and map; run
`phy::ar5008::prepare` at the target with the retained `iniAddac` (written
back, as Linux edits it in place) and require the record's preparation and
the probe's TPCRG5 overlap; then bump the generation and run the same
`initialize`. No fast channel change is used (`ath9k_hw_reset` falls back
to the same full reset). Supervisor and remove follow the AR9280 owner,
with periodic calibration from `calibration::ar5008::Periodic` (AR9160
multi-sample IQ per short tick, three-chain NF history every long tick;
AR5416 NF only). Suspend retires the station, then `identity::sleep_ar5008`
(COLD `ath9k_hw_disable`, the ASPM AR5418 D3 word, FULL_SLEEP with the
AR5416 RTC kept out of reset); resume (`ath_pci_resume`) re-disables
RETRY_TIMEOUT and spawns the reset. Smokes:
`smoke_ath9k_ar5008_native_profile_binds_chip_band_and_masks`; the
`smoke_ath9k_ar5416_full_sleep_keeps_rtc_out_of_reset` smoke now covers the
ASPM D3 word.

Known AR5416/AR5418/AR9160 gaps: no such board has been measured, so no
`N54A`/`N60A` record exists in-tree and every probe stays unadmitted until
one is provisioned; a map whose initial primary record is absent cannot
bind; ANI is not run; HT20/HT40 TX power and every HT owner are out of
scope; open-loop maps stay refused; DFS, NO_IR and indoor-only channels are
refused. The AR5008 smokes pass on x86_64; aarch64 execution is pending. No
physical AR5416, AR5418 or AR9160 receipt exists.

**AR9003 identity foundation (`ar9300_enablement`, implemented; validation
pending).** `ar9003.rs` is a separate generation module, so `chips.rs`
(`Revision::decode` still refuses macVersion 0x1c0) and every AR5008/AR9002
trace are unchanged; the only shared edit is `identity::RegisterIo::wait_us`
(`ath9k_hw_wait` with an explicit timeout; `wait` delegates to it with the
unchanged 100 ms). `ar9003::Chip::Ar9300` is PCIe `0x0030`
(`AR9300_DEVID_PCIE`, chip_chainmask 7). `Revision::decode` accepts only
the `AR_SREV_ID == 0xff` format with macVersion `AR_SREV_VERSION_9300`
(0x1c0), keeps `AR_SREV_REVISION2` (`ar9300_22()` is macRev 3) and records
`AR_SREV_TYPE2_HOST_MODE` (`ath9k_hw_disablepcie` is a no-op for non-AR5416
parts). `power_on_chip` follows `__ath9k_hw_init`: wrong silicon or device
is refused before the first write; `AR_WA` is latched with
`AR_WA_D3_L1_DISABLE | AR_WA_ASPM_TIMER_BASED_DISABLE`;
`ath9k_hw_set_reset_power_on` (AR_WA + 10 µs, force wake EN|ON_INT, no
`AR_RC_AHB`, RTC reset 0/1, `AR_RTC_STATUS_ON`) and the WARM
`ath9k_hw_set_reset` (`AR_RC_HOSTIF` only after a local/RADM sync timeout,
the AR9300 `AR_CFG_HALT_REQ`/`HALT_ACK` DMA halt with 20 × `AH_WAIT_TIMEOUT`,
`AR_RTC_RC` WARM, 50 µs, release); `ath9k_hw_set_power_awake` (power-on only
from SHUTDOWN, no PLL here, `POWER_UP_TIME / 50` poll, `PWR_SAV` clear);
`AR_PHY_CHIP_ID`.

`ar9003/eeprom.rs` is `ar9300_eeprom_restore_internal` over the 1088-byte
`struct ar9300_eeprom`: EEPROM through the AR9300 `AR_EEPROM_STATUS_DATA`
(0x4084) at `AR9300_BASE_ADDR` 0x3ff, 0xfff, 0x1ff, then OTP
(`0x14000`/`0x15f18`/`0x15f1c`, 1 ms valid wait) at 0x3ff, 0x1ff; bytes are
read downward exactly as `ar9300_read_eeprom`/`ar9300_read_otp`;
`ar9300_comp_hdr_unpack`, the additive `ar9300_comp_cksum`, `_CompressNone`
(whole map) and `_CompressBlock` (`ar9003_eeprom_struct_find_by_id`
reference copy, then `ar9300_uncompress_block` runs), at most `MSTATE` 100
blocks, length `< 1024` and `<= cptr`. `ar9003/templates.rs` holds the five
`ar9300_eep_templates` (default 2, x112 5, h116 4, h112 3, x113 6) as bytes
dumped from the compiled Linux initializers. Policy over Linux (never invent
board values): a bad header, bad checksum, unknown code or reference, run
outside the block or map, or a read below byte 0 is refused instead of
skipped; an image no block was restored into is refused (Linux would use
`ar9300_default` whole); a MAC the board did not write is refused; and
template bytes are accepted only when the restored `templateVersion` names
the template they came from (`ar9300_default` for board id 2, or the block's
own reference). `Identity::decode` takes `ath9k_hw_ar9300_get_eeprom`'s MAC,
`regDmn`, `opFlags` (one band required) and `txrxMask` nibbles, refusing an
invalid MAC (Linux: random address) and an empty or out-of-chip mask (Linux:
`fixup_chainmask`), plus the `txrxgain` nibbles. `ar9003/initvals.rs` is
every table of `ar9003_2p2_initvals.h` (20 tables, 1638 rows, generated
verbatim); `ar9003/ini.rs::Tables::ar9300` is `ar9003_hw_init_mode_regs`'
AR9300 branch plus `ar9003_hw_init_mode_gain_regs` (TX gain modes 0–5 with
type 5 only on `AR_SREV_9300_22`, modes 6/7/8+ and RX modes 2/3 keeping the
lowest-ob/db and common defaults; `tx_gain_buffalo` is never set). Smokes:
`smoke_ath9k_ar9300_identify_power_on_and_restore`,
`smoke_ath9k_ar9300_eeprom_restores_referenced_template_block`,
`smoke_ath9k_ar9300_eeprom_otp_and_base_fallback_order`,
`smoke_ath9k_ar9300_eeprom_refuses_template_fallbacks`,
`smoke_ath9k_ar9300_ini_selection_follows_txrxgain` (FNV-1a oracle over the
886 default-selected 2 GHz HT20 rows).

AR9003 PHY preparation (step 2). `ar9003/phy.rs::prepare` is the
inactive full-reset preparation of one 20 MHz AR9300 channel (2412–2472,
2484, 5180–5825 in a band `opFlags` enables; anything else is
`Policy` before the first write) in `ath9k_hw_reset` order after the chip
reset: interrupts/queues/RX off, `ar9003_hw_mark_phy_inactive`,
`ath9k_hw_init_pll` (`ar9003_hw_compute_pll_control` 0x142c, 100 µs,
`AR_RTC_FORCE_DERIVED_CLK`), `ar9003_hw_process_ini` (SoC pre, MAC/BB/radio
core, SoC/MAC/BB/radio post with per-array `regWrites`, column 1 for
non-modal arrays, modes index 1 / 4; `ar9003_doubler_fix`; RX gain column
1, TX gain at the modes index, the 5 GHz fast-clock table
(`ATH9K_HW_CAP_FASTCLOCK`), the Japan 2484 CCK FIR rows;
`ar9003_hw_override_ini` (RX_DIS|RX_ABORT, `AR_PCU_MISC_MODE2`, the
`AR_PHY_CL_CAL_ENABLE` → `TX_CL_CAL` fact retained), HT20
`ar9003_hw_set_channel_regs` (two `AR_PHY_GEN_CTRL` reads, GF detect off,
`AR_2040_MODE` 0, GTXTO/CST), `ar9003_hw_set_chain_masks` (alt-chain swap
for mask 5, `ATH9K_HW_CAP_APM` 7 → 3 selfgen) and `ath9k_hw_apply_txpower`),
`ar9003_hw_set_rfmode` (2 GHz DYNAMIC; 5 GHz OFDM|DYNAMIC|DYN_CCK_DISABLE),
`ar9003_hw_set_delta_slope`, `ar9003_hw_spur_mitigate` (MRC CCK over the
fixed 2420/2440/2464/2480 list, OFDM over the band's `spurChans`, HT20
branch), `set_board_values` and `ar9003_hw_set_channel` (fractional
`CHANSEL_2G`, doubler-halved `CHANSEL_5G`, `SYNTH4` long shift, the
`SYNTH7` load toggle); it ends with PHY inactive, IER 0 and `AR_CR_RXD`.
`ar9003/board.rs` is `ath9k_hw_ar9300_set_board_values` with every helper's
AR9300 branch (xPA timing on `featureEnable` bit 7, xPA bias with
MSB/short-to-ground, `AR_SWITCH_TABLE_COM`/`COM2`/per-chain tables for
rx|tx chains, drive strength, xLNA bias, xatten DB/margin with the 5 GHz
three-point interpolation, quick drop, the `AR_RTC_REG_CONTROL0/1`
internal regulator or `AR_RTC_FORCE_SWREG_PRD`, crystal tuning caps,
minCCApwr, TX-end-to-xPA-off, thermometer). `ar9003/power.rs` is
`ath9k_hw_ar9300_set_txpower` with PAPRD and TPC off (the Linux
defaults): CCK/legacy/HT20 targets by `ar9003_hw_power_interpolate`
(HT40 slots zero), the 11B/11G/HT20 or 11A/HT20 CTL modes with
`ath9k_hw_get_scaled_power` over the band `antennaGain`, the twelve rate
words, `ar9003_hw_calibration_apply` (per-chain pier selection, the
unmasked sign-extended `OLPC_GAIN_DELTA` RMW Linux performs, error-estimate
mode 3, the AR9300 temperature-slope variants, `THERM_CAL_VALUE`),
`AR_TPC` and `AR_PHY_PWRTX_MAX` 0; the plan (targets, `max_power_level`,
correction/temperature/voltage and the `nf_2g`/`nf_5g` cal/power facts) is
computed before any write. Policy over Linux: a ceiling above
`MAX_RATE_POWER`, an empty or foreign TX mask and a transmit chain with no
calibration pier within 1000 MHz (Linux presumes a zero correction) are
refused. Smokes:
`smoke_ath9k_ar9300_txpower_matches_linux_oracle` (FNV-1a over 100
template × channel × CTL cases, plain and with synthetic pier data,
against the `ar9003_eeprom.c` target/CTL/calibration functions compiled
verbatim over the five templates), `smoke_ath9k_ar9300_prepare_channel_registers`,
`smoke_ath9k_ar9300_board_values_follow_eeprom_flags`. Not prepared: HT40,
half/quarter rate, PAPRD, TPC, `ath9k_hw_set_clockrate`'s fast-clock
`AR_USEC` (MAC owner).

AR9003 EDMA formats (step 3). `ar9003/edma.rs` is the descriptor and
queue-register layer of `ar9003_mac.c`, separate from the AR9002
`descriptor` path: `tx_control` is `ar9003_set_txdesc` for an AR9300
(`desc_len` 0x17, `AR_DescId` 0x168c, TX/CtrlStat, QCU, four buffer
pointers/lengths, the `ctl10` pointer checksum; first/last rate series
tries/rates/durations/RTS-CTS qualifiers/2040/GI/STBC/chain select,
`AR_Not_Sounding`, per-series TX power; non-first buffers carry only
`AR_TxMore`), restricted to clear keys and `AGGR_BUF_NONE`; `set_link` is
`ar9003_hw_set_desc_link`. `StatusRing` is `ath9k_hw_setup_statusring`
(`AR_Q_STATUS_RING_START`/`END` = start + size × 36),
`ath9k_hw_reset_txstatus_ring` and `ar9003_hw_proc_txdesc` (pending while
`AR_TxDone` is clear; otherwise the tail advances and the entry is
cleared, a foreign `AR_DescId`/`AR_TxRxDesc` is an error, and the decoded
rate index, sequence, TID, QCU, descriptor id, timestamp, error/underrun
flags, BA bitmap, retry counts and RSSI are returned). `set_rx_bufsize`,
`add_rx_buffer` (`AR_HP_RXDP`/`AR_LP_RXDP`, queue depths 16/128) and
`process_rx` (`ath9k_hw_process_rxdesc_edma` over the 48-byte
`ar9003_rxs`, including the OFDM-restart-on-non-last-subframe rule) cover
the receive FIFOs. Smokes:
`smoke_ath9k_ar9300_edma_tx_control_and_status_ring`,
`smoke_ath9k_ar9300_edma_rx_status`.

AR9003 EDMA DMA owner (step 3b). `ar9003/packet.rs` is a packet owner
parallel to the AR9002 `packet::Packet` over the same `packet::Port`
(AR9002 code untouched). `prepare` allocates the two `ar9003_txc`
slots, a 16-entry TX status ring (`ath_tx_edma_init`; any size is valid
hardware), two payload buffers and 4 HP + 8 LP receive buffers of one
4 KiB page each (`ath_rx_edma_init`), clears every TXC/TXS/RXS, programs
`AR_Q_STATUS_RING_START`/`END` (`ath9k_hw_reset_txstatus_ring`) and
`AR_DATABUF_SIZE` 4048 with readback while BME, both FIFOs, all QCUs and
IER are off. `start` is `ath_edma_start_recv`: `ar9003_hw_rx_enable`
(`AR_CR` 0), every HP then LP buffer pushed (`ath_rx_edma_buf_link`),
BME, then `ath9k_hw_startpcureceive`. A legacy frame is encoded by the
shared `descriptor::transmit`/`transmit_series` and carried into the
`ar9003_txc` (`ctl11..18`/`ctl20..22` hold the AR5416 `ctl0..7`/`ctl9..11`
fields) with the port's reduced TX chain mask in every series;
`ath9k_hw_puttxbuf` pushes the QCU 0 FIFO with no `AR_Q_TXE`
(`ath_tx_txqaddbuf` EDMA). `delivery` is `ath_tx_edma_tasklet` on the
status ring (`ar9003_hw_proc_txdesc`, `ath9k_hw_clear_txstatus`, qid 0,
TXC and payload unchanged, status words 3 and 8 judged by the shared
`transmit_status`/`transmit_feedback`, which share the AR5416
`ds_txstatus1`/`ds_txstatus9` layout). `receive` is `ath_edma_get_buffers`
HP before LP: `ath9k_hw_process_rxdesc_edma`, the shared legacy
`descriptor::receive` over `rxs` words 1..5/11 (the AR5416
`ds_rxstatus0..4`/`8` layout), status cleared and the buffer re-pushed
to its FIFO. `stop` is `ath_stoprecv` (`AR_DIAG` park, filter 0,
`AR_CR_RXD`, `AR_CR_RXE(ah)` 0xc poll without the pre-AR9300 DMADBG_7
hang test), `ath9k_hw_abort_tx_dma`, IRQ kill, BME off and the PCIe
ordered idle proof before any allocation is released. `ar9003/irq.rs`
is the EDMA interrupt path: `ath9k_hw_init_interrupt_masks` (AR9300 RX
mitigation 2000/500, priority routes closed), `ath9k_hw_set_interrupts`
for the `ath9k_start` EDMA imask (IMR 0x81800175, `AR_IMR_S2` GTT | CST |
BB_WATCHDOG, QCU 0 TXOK/TXERR via `TXQ_FLAG_TXINT_ENABLE`, no GENTMR under
`ATH9K_HW_CAP_AUTOSLEEP`), `__ath9k_hw_enable_interrupts` with
`AR_PCIE_MSI` 0x40a4, `ath9k_hw_kill_interrupts` and `ar9003_hw_get_isr`
(RAC: `AR_ISR_S2` mapping, `ar9003_hw_bb_watchdog_read`, HP/LP/TX
decode, `AR_ISR_S5_S` 0xdc, sync causes with the `AR_RC_HOSTIF` pulse);
FATAL or a BB watchdog (`ath_isr` `goto chip_reset`) fails the owner, and
RXEOL drops RXEOL|RXORN until `service_end`. Policy over Linux: an
`rs_more` chain is dropped with its continuation buffers (no
reassembly), a corrupt RX status or foreign status-ring entry fails the
owner instead of being skipped, one frame is in flight. Smokes:
`smoke_ath9k_ar9300_edma_packet_owner_tx_rx_and_stop`,
`smoke_ath9k_ar9300_edma_interrupt_mask_and_cause`.

AR9003 station MAC profile (step 3c). `ar9003/mac.rs::prepare` is the
AR9300 profile of the shared `mac::prepare_chip` recipe (which stays
byte-identical for AR5008/AR9002): parked engines and `AR_PHY_ACTIVE`
(0xa20c on AR9003) are required, the MAC must be the restored map's and
the band enabled in `opFlags`; the shared `peer_clocked` runs at
`ath9k_hw_set_clockrate`'s clock (`Clock::Ofdm2g` on 2 GHz, `Clock::Fast5g`
under `ATH9K_HW_CAP_FASTCLOCK` on 5 GHz; only `AR_USEC_USEC` is
rewritten, the fast-clock INI set the latencies), then `opmode`, `mfp`
(`AR_SREV_9280_20_OR_LATER`), the 128-entry key-cache clear, `queue0`,
`AR_Q_DESC_CRCCHK_EN` (`ath9k_hw_resettxqueue`), `qos`,
`AR_STA_ID1_PRESERVE_SEQNUM` and the EDMA `ath9k_hw_set_dma` (no AHB
prefetch or `AR_FTRIG`, 128-byte TX/RX DMA, `AR_RXFIFO_CFG` 0x200,
`AR_RXBP_THRESH` HP/LP 1, `AR_PCU_TXBUF_CTRL` 0x700; `AR_DATABUF_SIZE`
and the status ring belong to the EDMA packet owner). `rf_silent` decodes
`EEP_RF_SILENT` (byte 35; reserved bits or a pin outside
`AR9300_GPIO_MASK` refused), the input is configured through the AR9300
`AR_GPIO_OE_OUT` 0x4050 (`AR_GPIO_OE_OUT_DRV_NO`) and `rf_kill_asserted`
is `ath_is_rfkill_set` over the `AR_GPIO_IN` 0x404c bit. Smoke:
`smoke_ath9k_ar9300_mac_profile_dma_clock_and_rf_silent`.

AR9003 calibration (step 4). `ar9003/calib.rs::Calibration::run` is
`ar9003_hw_init_bb` (`AR_PHY_ACTIVE_EN`, `ath9k_hw_synth_delay` over
`AR_PHY_RX_DELAY` 0xa254 + `BASE_ACTIVATE_DELAY`) and the PCOEM
`ar9003_hw_init_cal_pcoem` as it runs on AR9300 (no `ATH9K_HW_CAP_RTT`, no
MCI, fresh channel calibration data as `ath9k_hw_reset` leaves it): chip
chain masks (`ar9003_hw_set_chain_masks`, APM-reduced selfgen), `TX_CL_CAL`
from the INI `AR_PHY_CL_CAL_ENABLE` fact sets `AR_PHY_CL_CAL_CTL` and
forces the AGC calibration, `TX_IQ_CAL` programs the
`AR_PHY_TX_IQCAL_CONTROL_1` `DELPT` 32 field (without
`TX_IQ_ON_AGC_CAL`, Linux never runs
`ar9003_hw_tx_iq_cal_post_proc` or `_reload` on AR9300), the carrier-leak
bracket (PHY inactive, 5 µs, `RX_DELAY_DELAY`, PHY active; INI delay
restored after), the AGC `CAL` poll for `AH_WAIT_TIMEOUT`, the
`ar9003_hw_manual_peak_cal` CALDAC binary search per receiving chain (run
whatever the poll returned), the `CLC_SUCCESS` sample of
`ar9003_hw_cl_cal_post_proc`, runtime chain masks and
`ar9003_hw_init_cal_common` (IQ mismatch calibration started with
`PER_MAX_LOG_COUNT`). An AGC timeout fails the attempt (`ath9k_hw_reset`
`-EIO`). The per-chip branches of `ar9003_hw_init_cal_settings`
(`ar9003_calib.c:317`): `TX_IQ_CAL` is `AR_SREV_9300_20_OR_LATER`
(every modeled chip) and `TX_IQ_ON_AGC_CAL` is `AR_SREV_9485_OR_LATER`
non-9340 (AR9485, AR9462, AR9565); on those chips `run` sets
`AR_PHY_TX_IQCAL_CONTROL_0` `ENABLE_TXIQ_CAL` and runs
`ar9003_hw_tx_iq_cal_post_proc` after the AGC calibration — the
chan-info reads, `ar9003_hw_calc_iq_corr` (with `ar9003_hw_solve_iq_cal`
and `ar9003_hw_find_mag_approx`), `ar9003_hw_tx_iq_cal_outlier_detection`
(`:888`: the `CORR_COEFF_B1/B2` table only when not AR9485) and the
`TXIQCAL_DONE` state carried in the report, which
`Calibration::fast_channel_change` `ar9003_hw_tx_iq_cal_reload`s
(`:1152`: same not-9485 table). The
AR9485 TX IQCAL register map splits from the other parts
(`TX_IQCAL_CONTROL_0` 0xa5c4, `CONTROL_1` 0xa5c8, `STATUS_B0` 0xa5f0,
`CORR_COEFF_B0` 0xa5d0, against 0xa644/0xa648/0xa68c/0xa650). Ported from the SoC init path (`ar9003_hw_init_cal_soc`, `:1576`)
where it does not need an SoC chip: `ar9003_hw_tx_iq_cal_run` (`:977`)
and `ar9003_hw_dynamic_osdac_selection` (`:333`, AR9550 2 GHz only).
No modeled chip takes the SoC path, so neither has a live caller.
`Calibration::fast_channel_change` is the `init_cal`-with-`AH_FASTCC`
half of `ath9k_hw_do_fastcc` (`hw.c:1788`): on `TX_IQ_ON_AGC_CAL` chips
the AGC calibration and the TX IQ post-processing re-run fresh, on
other chips the saved coefficients are reloaded and the saved
carrier-leak table is re-applied; the owner's retunes are still full
generation resets, so it has no owner caller yet. Not ported: the
AR9550 three-pass `ar955x_tx_iq_cal_median` (`:1033`; no AR9550 is
modeled) — blocked on AR9550 modeling first. `Periodic::start` is the reset tail's `ath9k_hw_loadnf`
(result ignored as Linux) + `ath9k_hw_start_nfcal(ah, true)`;
`Periodic::tick` is `ath_ani_calibrate` without ANI over
`ar9003_hw_calibrate`: the one-entry circular IQ list (no AR9003
calibration timeout; `ar9003_hw_iqcal_collect` accumulates the
`ah->txchainmask` chains of `AR_PHY_CAL_MEAS_0/1/2`,
`ar9003_hw_iqcalibrate` over `numChains` with the `> 0x80000000` sign
test, ±63 clamps, 7-bit `AR_PHY_RX_IQCAL_CORR_B0/1/2` fields and the
chain-0 enable — and on AR9565 a saturated (±63) coefficient aborts the
whole calibration, `:274`, with no write and no enable, while the
calibration is still marked done), the 20 min
`ath9k_hw_reset_calvalid` restart, and on
the 30 s long calibration `ath9k_hw_getnf` (`ar9003_hw_do_getnf` over
`AR_PHY_CCA_0/1/2`, `ath9k_hw_nf_sanitize` with the AR9300 limits
-110/-125/-60 (2 GHz) and -115/-125/-60 (5 GHz), the five-entry history),
`ath9k_hw_loadnf` (a 22.2 ms timeout closes the generation, Linux's
`RESET_TYPE_CALIBRATION`) and `ath9k_hw_start_nfcal(ah, false)`. The IQ
totals are never cleared in Linux (`ath_hw` lifetime); `IqTotals` is
carried by the owner across generations. Policy over Linux: the NF history
is seeded from this channel's interpolated `nf_cal` (Linux reads the
band's value the previous `ath9k_hw_apply_txpower` left); the
`caldata->tx_clcal` copy is kept in the `Report` (`TxClCal`): `run`
saves it when the AGC calibration reports `CLC_SUCCESS`, and only
`Calibration::fast_channel_change` re-applies it — a full reset never
consumes it, because `ath9k_hw_reset` clears `TXCLCAL_DONE` before
every full-reset `init_cal` (`hw.c:2029`) and zeroes the whole
`caldata` when the channel changes, while the fast channel change
returns from `ath9k_hw_reset` before that clear (`hw.c:1897`). Smokes:
`smoke_ath9k_ar9300_init_and_periodic_calibration`,
`smoke_ath9k_ar9300_calibration_refusals`,
`smoke_ath9k_ar9003_tx_iq_enabled_cals`,
`smoke_ath9k_ar9565_tx_iq_cal_post_proc`,
`smoke_ath9k_ar9485_tx_iq_cal_post_proc`,
`smoke_ath9k_ar9003_tx_iq_cal_outlier_and_reload`,
`smoke_ath9k_ar9565_rx_iq_saturation_abort`,
`smoke_ath9k_ar9003_tx_iq_cal_run`,
`smoke_ath9k_ar9003_dynamic_osdac_selection`,
`smoke_ath9k_ar9300_fast_channel_change_reload`,
`smoke_ath9k_ar9565_fast_channel_change`,
`smoke_ath9k_ar9300_fast_channel_change_refusals`.

AR9300 signed records (step 5a, format only). `admission::Facts::new_ar9300`
keys the 128-byte `N93A` v1 record (same layout as `N87A`/`N80A`) to one
20 MHz channel in a band `opFlags` enables (`ar9003::phy::channel_supported`;
channel byte = IEEE channel, 2.4 GHz 1..14 including 2484, 5 GHz 36..165),
file `ath9k/ar9300-admit-v1-ch<N>-<mac>.bin`. Its identity hashes the PCI
function, `AR_SREV` version/revision/host mode, the restored 1088-byte
`ar9300_eeprom` and its decoded identity (EEPROM/template version,
`regDmn`, `opFlags`, effective masks up to 0x7, txrxgain), the
`ar9003::phy::prepare` facts (modes index, `TX_CL_CAL`, APM selfgen mask,
gain-array rows), the `ath9k_regd_get_ctl` value and the
`ath9k_hw_ar9300_set_txpower` plan at the 40 half-dB maximum (targets,
`max_power_level`, per-chain correction/temperature/voltage/NF cal and
power, temperature slope). The factory antenna gain is the band's
`antennaGain` (negative counts as zero). No record or board value is
supplied in-tree. Smoke:
`smoke_ath9k_ar9300_admission_records_bind_channel_ctl_and_magic`.

AR9300 owner (`ar9300_enablement`, steps 5b-0..5b-4). Step 5b-0:
`station::Engine` (`station/engine.rs`) is the packet-engine trait
`station::Radio<P, E, K: Engine = packet::Packet<P>>` drives; the AR9002
`packet::Packet<P>` implements it by delegating to its inherent methods
(mechanical extraction: AR9285/AR9287/AR9280/AR5008 behaviour and
register streams unchanged). Step 5b-1: `ar9003/packet/engine.rs` implements `station::Engine` for
the AR9003 EDMA `ar9003::packet::Packet<P>`: start, the queue-0 legacy
`submit`/`submit_rates`, `delivery`/`receive` (already the shared
`Delivery`/`ReceiveStep`), interrupts, `stop`, plus the new inherent
`check_transmit` (port permission + physical re-proof), `set_peer`
(`mac::peer_clocked` at the port's band clock, as AR9002) and
`long_calibration` (Busy while a frame is in flight, then the port's
step). `service_begin` maps `ar9003_hw_get_isr`'s causes onto the shared
`irq::Events` (RX = HP | LP, `txqs` 0: EDMA never fills `intr_txqs`, no
`TIM_TIMER` without power save). The AR9003 engine carries no HT, EDCA,
QoS, RX/TX block-ack, aggregation or power-save program: every grant is
`None` (so the station never attempts them) and every direct call returns
what the AR9002 owner returns when that program is absent (`State`;
`submit_ht` `Packet`; `set_ht` `Access` after the geometry/phase checks;
a PM-marked `submit` `State`; `pair_delivery` `None`; the shared HT
`periodic::Owner` is never bound).
Step 5b-2: `packet_native::Calibrated::Ar9300` (`Native::new_ar9300`)
retains the signed `N93A` grant, the dual-band host `Permission` the
power plan was computed under (`permitted` requires the same country and
frequency, a host ceiling at least that one and the record not lowering
it), the band clock (`ar9003::mac::clock`), `ah->txchainmask`,
`ATH9K_HW_CAP_APM` (`miscConfiguration` bit 3, cross-checked against the
prepared `AR_SELFGEN_MASK`), the AR9300 `EEP_RF_SILENT` input (re-proved
on `AR_GPIO_IN` 0x404c in every physical readback; the AR9002 0x4048
input is not used) and the `ar9003::calib::Periodic` owner. Its physical
readback re-proves the twelve `AR_PHY_POWER_TX_RATE` words
(`ar9003::power::rate_words`); the AR9002 `AR_PHY_SYNTH_CONTROL`/
`AR_PHY_TURBO` checks are skipped for this variant only.
`long_calibration` is `Periodic::tick` under `access()` (timeout →
`Timeout`, which closes the generation as Linux's
`RESET_TYPE_CALIBRATION`); after every step the `IqTotals` are copied to
an owner-held cell so the next generation continues them.
`tx_chainmask()` is `xmit.c::ath_txchainmask_reduction` for legacy
rates (all below 0x90): 0x3 on a 5 GHz channel of an APM board whose
`txchainmask` is 0x7. `ar9300_reset_tail` is the `ath9k_hw_reset` tail:
`AR_CFG_LED` = pre-reset `saveLedState` | `AR_CFG_SCLK_32KHZ`,
`Periodic::start` (`ath9k_hw_loadnf` + `ath9k_hw_start_nfcal(ah, true)`)
and `ar9003_hw_bb_watchdog_config` at the AR9300 25 ms timeout (IRQ on,
chip reset off, `AR_PHY_WATCHDOG_CTL_1` 0xffff0085 with readback);
`ar9003_hw_disable_phy_restart` is a no-op for a fresh generation (no
`bb_watchdog_last_status`). AR5008/AR9002 variants, readbacks and
register streams are unchanged.
Step 5b-3 (engine dispatch): `station::Dispatch<P>` (`station/engine.rs`)
holds either the AR9002 `packet::Packet<P>` or the AR9003
`ar9003::packet::Packet<P>` (boxed) and implements `station::Engine` by
delegating every operation to the held engine's own `Engine` impl. The
native station is `NativeRadio = station::Radio<Native, NativeEnvironment,
Dispatch<Native>>` and `interface::Native = Device<Native,
NativeEnvironment, Dispatch<Native>>` (`interface::Device` and the
`idle` station helpers are generic over the engine, defaulting to the
AR9002 packet owner for fixtures). The AR9285/AR9287/AR9280/AR5008 owners
pass `packet.into()` (the `Ar9002` arm): behaviour and register streams
unchanged.
Step 5b-4 (`ar9300_owner.rs`, modelled on the AR9280 owner): `0x0030`
(`ath9k-ar9300`) is registered in the ath9k PCI table with remove and
device-PM hooks. Probe: singleton reservation and PCI parking, BAR0 of at
least 0x16bd8 (the last `ar9300_2p2_radio_core` row), `ar9003::identify`
(power-on, `AR_SREV`, EEPROM/OTP restore), the pre-reset `AR_CFG_LED`
(`ath9k_hw_reset` reads it from the awake chip after `ath9k_hw_init`),
`ar9003::phy::prepare` at 2412 MHz with `ath9k_regd_get_ctl` over
`Factory::from_eeprom(regDmn[0])` (`initial_ctl` | `CTL_11G`, 5 GHz
`initial_ctl_5ghz` | `CTL_11A`) and a zero power limit (no TX power above
zero is programmed before the host ceiling is known), cross-checked
against `ar9003::phy::expected`, then the `N93A` load; an absent or
foreign record leaves the chip unadmitted (`ar9003::disable_and_sleep`).
`ar9003::phy::expected` derives `prepare`'s result with no register access
(same checks and plan, modes index, APM selfgen mask, gain-array
`regWrites`, `TX_CL_CAL` from the last INI row writing `AR_PHY_CL_CAL_CTL`
in `ar9003_hw_process_ini` order; no such row refuses), so records for
other channels and the admitted channel mask are computed without touching
the chip. Initialize: `Permission::from_domain_dual` with the signed
ceiling, PCI BME off, `ar9003::power::plan` + `program` at that ceiling
(`ath9k_hw_apply_txpower`), `ar9003::calib::Calibration::run` under the
grant and a live dual-band permission, `Native::new_ar9300` (with
`Periodic::new` over the carried `IqTotals`), `ar9003::mac::prepare`,
`ar9300_reset_tail` with the saved LED, MSI arm, EDMA `Packet::prepare`,
`station::Radio::new(packet.into(), ..)` (noise = chain-0 default NF,
`ath9k_hw_getchan_noise` before any history) and `interface::publish`.
Retune (`channels` routes non-AR9285 20 MHz requests after AR9280),
terminal-station recovery and resume share one generation reset (hang
recovery is the in-place reset below): the target record and
permission first, retire with proven DMA stop and BME off,
`ar9003::set_power_awake` only after FULL_SLEEP (`ath9k_hw_setpower` is a
no-op on an awake chip), the new `AR_CFG_LED`, `ar9003::reset_reg`
(`ath9k_hw_set_reset_reg`) COLD when `chip_fullsleep` or `AR_Q_TXE` != 0
or `AR_CR & AR_CR_RXE(0xc)` (`ath9k_hw_chip_reset`), else WARM; an
`AR_SREV` that must decode to the probe's revision; `prepare` at the
target equal to `expected`; then initialize. The `ath9k_hw_init_pll` that
`ath9k_hw_chip_reset` runs is `prepare`'s PLL write (Linux marks the PHY
inactive before the chip reset; here the reset precedes `prepare`'s
`mark_phy_inactive`, which the chip reset already left inactive). The
supervisor polls every 500 ms: a queued in-place reset runs first; a
terminal station is reset (three failures, `DeviceGone` or `BadState`
stop it); otherwise `long_calibration` runs the due `Periodic` steps. Suspend
(`ath_pci_suspend`): retire, then `ar9003::disable_and_sleep` =
`ath9k_hw_disable` (COLD `set_reset_reg`, `ath9k_hw_init_pll`) +
`ath9k_set_power_sleep` for AR9300 without MCI (`AR_STA_ID1_PWR_SAV` set,
`AR_RTC_FORCE_WAKE_EN` and `AR_RTC_RESET_EN` cleared, 2 µs, `AR_WA`
without `AR_WA_D3_L1_DISABLE`; no `AR_RC` write).
`ar9003_hw_configpcipowersave` runs only from `initialize`
(`ath9k_start`, restore) and `remove` (`ath9k_stop`, power-off); it is
not called on suspend (Linux calls it from `ath9k_stop`, not
`ath_pci_suspend`) or on reset.
Resume clears PCI config 0x41 and runs the generation reset (COLD).
**In-place reset (`main.c::ath_reset`).** Where Linux calls
`ath9k_queue_reset` the AR9003 EDMA packet owner records a
`station::ResetType` instead of closing: `ath_isr`/`ath9k_tasklet` FATAL
and BB watchdog (`FatalInt`/`BbWatchdog`, `service_begin`), a queue-0
frame past its 1 s completion window (`TxHang`, the
`ath_tx_complete_check` counterpart, `delivery`), a failed periodic
`ar9003_hw_calibrate` step (`Calibration`), and
`station::Radio::rx_inactive_check` (`link.c::ath_hw_rx_inactive_check`:
4 s window, at least one RX service per second, `rx_active_count` counted
once per poll pass that consumed a receive buffer; policy: only while
associated, since an idle unassociated receiver may hear nothing). The
station keeps the cause (`ATH_OP_HW_RESET`: `poll`, `send`, scans and
joins report Busy, `interface::progress` leaves the link and rings
alone) only from Passive/Open with nothing but a plain data frame in
flight and no handshake running; otherwise it fails and the generation is
retired as before. The supervisor then runs `ar9300_owner::reset_in_place`
under `CONTROL`, the owner and the station lock: `ath_prepare_reset`
(`Radio::pause_for_reset`: IER killed with the MSI vector kept,
`ath_stoprecv`, `ath_drain_all_txq` dropping the in-flight frame without
training rate control, BME off and the quiescence proof; every ring and
buffer stays owned), `ath9k_hw_reset` on the same primary (LED,
`ath9k_hw_chip_reset` COLD/WARM by `AR_Q_TXE`/`AR_CR_RXE`, `AR_SREV`,
`phy::prepare` equal to the record's, the power plan at the generation's
host permission, a fresh `Calibration::run` — no per-channel `caldata` is
kept, so TX IQ/CL are re-measured rather than restored —,
`ar9003::mac::prepare`, `Native::ar9300_recalibrated` (new `Periodic` over
the carried `IqTotals`) and `ar9300_reset_tail`), then `ath_complete_reset`
(`Radio::resume_after_reset`: status ring and RX buffer size re-programmed
(`ath9k_hw_reset_txstatus_ring`), `ath_startrecv` re-feeding the same
buffers, BSSID/AID and slot of the last `set_peer`
(`ath9k_hw_write_associd`), interrupts re-enabled). The station
generation, netdev, association, peer, host RSNA keys, sequence numbers
and receive epoch stay. Key cache: `ath9k_hw_reset` never clears
`AR_KEYTABLE` (only `ath9k_init_softc` does) and this owner programs no
hardware key entry (CCMP is host-side), so nothing is re-written. Any
failure stops the station and the next tick retires it through the
generation reset. Not ported: `ath_hw_check`'s AR9300
`ath9k_hw_detect_mac_hang` and the `RESET_TYPE_TX_GTT` path. The AR9002
owners (AR5008/AR9280/AR9285/AR9287) keep the generation reset for these
causes: their packet owner carries HT/EDCA/QoS/BA/power-save programs that
an in-place restart would have to re-apply. Smokes:
`smoke_ath9k_ar9300_in_place_reset_keeps_rings_and_restarts_rx_tx`,
`smoke_ath9k_in_place_reset_keeps_association_and_keys`.
The owner carries no HT, EDCA, QoS, block-ack, aggregation or power-save
program, matching the AR9280 station scope; ANI is not ported. Smokes:
`smoke_ath9k_ar9300_expected_preparation_matches_prepare`,
`smoke_ath9k_ar9300_disable_and_full_sleep`. The AR9300 smokes pass on
x86_64; aarch64 execution is pending. No physical AR9380/AR9390 board
record or receipt exists in-tree.

**AR9580 (`ar9580_enablement`, implemented; physical validation pending).**
Step 1
(identity and INI): `ar9003::Chip::Ar9580` is PCIe `0x0033`
(`hw.h::AR9300_DEVID_AR9580`, chip_chainmask 7). Linux tells it from an
AR9300 only by `reg.h::AR_SREV_9580` (macVersion `AR_SREV_VERSION_9580`
0x1c0 = the AR9300's, macRev >= `AR_SREV_REVISION_9580_10` 4);
`AR_SREV_9300` (macVersion only) is true for it too, so every AR9300
branch keyed on the macVersion applies unchanged (`ar9003_doubler_fix`,
quick drop, xPA timing, the `hw.c::ath9k_hw_set_reset` DMA halt, the
`ath9k_gpio_cap_init` AR9300 branch, which precedes the AR9580 one and
gives the same 16 pins / 0xf4ff) and `AR_SREV_9300_22` is false.
`Revision::decode` now splits the macVersion: an AR9300 requires macRev
< 4 and an AR9580 at least 4 (Linux would run the other chip's tables on a
mismatched device ID; here wrong silicon is refused before the first
write). The EEPROM restore limits are the AR9300's. `ar9003/initvals_ar9580.rs`
is every table of `ar9580_1p0_initvals.h` (20 names: 13 own tables of 1253 rows, generated
verbatim in file order; its seven `#define` aliases onto 2p2 tables are
aliases of the `ar9003/initvals.rs` constants). `ini::Tables::for_revision`
dispatches `ar9003_hw_init_mode_regs` on `AR_SREV_9580` before the AR9300
default: `Tables::ar9580` is the AR9580 branch (no PCIe SerDes arrays,
RX `ar9580_1p0_rx_gain_table`, TX `ar9580_1p0_low_ob_db_tx_gain_table`
defaults, 5-row DFS table) plus `ar9003_tx_gain_table_apply` (modes 0..6
each have an AR9580 table, mode 5 included; mode 7 keeps the low-ob/db
default; index >= 8 is mode 0) and `ar9003_rx_gain_table_apply` (mode 1
`ar9580_1p0_wo_xlna_rx_gain_table`; modes 2/3 keep the default);
`phy::prepare`/`expected` use it. AR9300 tables and streams are
unchanged. Smoke:
`smoke_ath9k_ar9580_revision_split_and_ini_selection` (FNV-1a oracle over
the 886 default-selected 2 GHz HT20 rows and every TX/RX gain mode,
computed from the local Linux headers).

The retained `ar9300_owner` also registers `0x0033`, binds its separate
`N95A` per-board/per-channel admission record, dispatches its INI/gain
tables and EEPROM board values, and runs the AR9300/AR9580
`ar9003_hw_init_cal_soc` calibration path. The native EDMA station,
in-place reset and retiring suspend/cold resume use that same owner.
This completes the initial AR9300-equivalent legacy20 profile; ANI,
HT/QoS/BA/power-save programs and physical board acceptance are outside
that profile. The software tests pass on x86_64 and aarch64; RF validation
remains separate.

**AR9462 (`ar9462_enablement`, in progress — not claimed).** Step 1
(identity and INI, plus owner probe and admission record):
`ar9003::Chip::Ar9462` is PCIe `0x0034`
(`hw.h::AR9300_DEVID_AR9462`, chip_chainmask 3, two chains). It has
its own macVersion `AR_SREV_VERSION_9462` 0x280, so no macRev split
against the AR9300 is needed; `Revision::decode` accepts only macRev
2 (`AR_SREV_REVISION_9462_20`, the 2.0 tables) and 3
(`AR_SREV_REVISION_9462_21`, the 2.1 tables) — the 1.0 tables were
removed from Linux as unavailable silicon. The EEPROM restore limits
are the AR9300's. `ar9003/initvals_ar9462.rs` is every table of
`ar9462_2p0_initvals.h` and `ar9462_2p1_initvals.h` (44 names: 22
transcribed tables of 1373 rows — 18 from 2.0, 3 from 2.1, and the 2.0
mac postamble from 9331 — generated verbatim in file order; the 2.0
mac-postamble `#define` is transcribed from
`ar9330_1p1_initvals.h::ar9331_1p1_mac_postamble`, the other 2.0
aliases point at the `ar9003/initvals.rs` 2p2 tables, and every 2.1
alias points at its 2.0 table). `ini::Tables::for_revision` dispatches
`ar9003_hw_init_mode_regs` on the 2.1/2.0 branches:
`Tables::ar9462` is the 2.0 set (2.1 swaps only its MAC core,
baseband postamble and SoC preamble) plus `ar9003_tx_gain_table_apply`
(modes 0/1/4 are the 9462 low/high/mix-ob/db tables; modes 2/3 fall
through to the AR9300 2p2 low-ob/db and high-power tables; modes
5/6/7 and index >= 8 keep the mode-0 low-ob/db default) and
`ar9003_rx_gain_table_apply` (mode 1 is the AR9300 2p2 wo-XLNA table;
mode 2 is the mixed table with the mix baseband core/postamble
overrides and the 5G-XLNA array; mode 3 is the 5G-XLNA-only table — an
alias of the mixed table — with the 5G-XLNA array; index >= 4 keeps
the common default). `phy::prepare`/`expected` program the sys2ant
postamble (9462-only in Linux) and the RX-gain overrides, and count
the override writes; Linux sets no DFS array for the AR9462, so
`dfs` stays empty, and the PCIe SerDes arrays are the
`pciephy_clkreq_disable_L1` table in both slots only when
`pll_pwrsave` enables them (awake on CONTROL+ON_D3, low-power on
CONTROL+ON_D0; `ath9k_hw_init_config` forces 7 for this chip, so the
resolved default sets both). The owner matches `0x0034` as
`ath9k-ar9462` and the admission record is `N46A` v1 (two-chain) under
`ath9k/ar9462-admit-v1-ch<N>-<mac>.bin`, binding the 2p0/2p1 INI
preparation. AR9300/AR9580 tables and streams are unchanged. Smokes
(written, not executed):
`smoke_ath9k_ar9462_revision_and_ini_selection` (FNV-1a oracle over
the 755 default-selected 2 GHz HT20 rows for each of 2.0 and 2.1, and
every TX/RX gain mode with the mode 2/3 override arrays, computed
from the local Linux headers, plus the SerDes `pll_pwrsave` selection
matrix) and
`smoke_ath9k_ar9462_admission_records_bind_part_channel_and_magic`.
WoW (wired, physical wake unmeasured): `ath9k_init_wow` — the
owner holds `ar9003::wow::Wow` only when `pci.c`'s `ATH9K_PCI_WOW`
`driver_data` applies (`wow::driver_data`, the thirteen `0x0034`
subsystems), and only then does the netdev advertise `wowlan_support`
(magic packet, disconnect, `MAX_NUM_PATTERN - 2` user patterns of 1..256
bytes, no offset; `set_wowlan`/`wowlan_config` keep a cfg80211-validated
`WowlanConfig`). System suspend with a configuration, an associated
station (`ATH_OP_PRIM_STA_VIF`), a non-zero `ath9k_wow_map_triggers` and a
settled generation (Open, nothing in flight, no queued reset; a frame in
flight gets up to 20 ms, `Radio::wow_flush`, as `ath9k_flush` waits for it,
`smoke_ar9285_wow_flush_waits_for_a_connection_poll`) takes
`ar9300_owner::wow_suspend` (`wow.c::ath9k_suspend`): disassociate/
deauthenticate patterns in slots 0/1, user patterns in slots 2.. (zero
padded, cfg80211 mask bytes as is), `Radio::wow_suspend` (interrupt mask
saved, `ATH9K_INT_BMISS` only via `ar9003::irq::wow`, service held),
`Wow::enable` with the keep-alive null frame (`ah->txchainmask`, band,
own MAC, AP), and `ath_pci_suspend` is bypassed (no retirement, no
FULL_SLEEP); the supervisor (ANI/calibration, hang check) is parked.
Anything else (Linux `ret = 1`) or a failed arming takes the ordinary
retiring suspend. Resume runs `ath_pci_resume`'s config 0x41 fix, then
`wow_resume` (`ath9k_resume`): `Radio::wow_resume` restores the saved
mask (`ar9003::irq::restore`), `Wow::wakeup` reads/clears the wake reason
and `ath9k_hw_configpcipowersave(ah, false)` re-runs
`ar9003::serdes::configure`; TSF2 restarts through the generic-timer
table (`ar9003::gen_timer::GenTimerTable`, `hw.c`'s `ath_gen_timer_table`
shape: 16 slots, `timer_mask`, sticky `tsf2_enabled`): `wow_resume`
calls `start_tsf2` — `AR_DC_AP_STA_EN` in `AR_DIRECT_CONNECT`,
`AR_RESET_TSF2_ONCE` in `AR_RESET_TSF` — when `wakeup` reports the
TSF2 enable clear and a TSF2 timer (index 8..15) was allocated. RX DMA, which `ath9k_hw_wow_enable` stopped (`AR_CR_RXD`), is
restarted by the in-place reset with the association kept: Linux reaches
it through `ath_restart_work` -> `ath_hw_rx_inactive_check` about 5 s
later; here `wow_resume` queues `ResetType::RxInactive` directly (RX is
known stopped) and restarts the connection monitor, so the access-proved
packet path never runs against the WoW-sleeping chip and no beacon loss
is found first. Not done: PCI PME_En / D-state
(platform-owned; `narf_bus::pci_pme::arm` has no driver caller) and the
MCI engine work in suspend (setup, GPM handling, profile flush); the
WoW `mci_enabled` flag itself is wired at probe (§3.12). Smoke (written, not executed):
`smoke_ath9k_ar9462_wow_suspend_resume_keeps_generation`.
The per-chip EEPROM board values (`board.rs`, including `thermo_cal`
and switch tables), noise limits and PCOEM calibration branches are
implemented, including live MCI profile duty-cycle application (§3.12).
Calibrated concurrent-TX and actual N46S NETWORK_SLEEP/FTP are linked
(§3.12–3.13) and await validation. Distinct N46P composes actual source ANI
(§3.16), separately from N46S, and awaits validation. The current source's CUS217
PCI matches (`pci.c:315..326`) add only a diagnostic in
`init.c::ath9k_init_pcoem_platform`; they select no missing AR9462 GPIO,
xatten, antenna or calibration program. Exact EEPROM board programming is
already retained. Broader HT/QoS/A-MPDU EDMA station profiles and physical
acceptance remain open; a platform-specific change needs its actual supplied
board data and a fresh preparation identity, not a guessed CUS flag.
**AR9485 (`ar9485_enablement`, in progress — not claimed).** Step 1
(identity and INI, plus owner probe and admission record):
`ar9003::Chip::Ar9485` is PCIe `0x0032`
(`hw.h::AR9300_DEVID_AR9485_PCIE`) and `0x0037`
(`hw.h::AR9485_DEVID_AR1111`), chip_chainmask 1, single chain. It has
its own macVersion `AR_SREV_VERSION_9485` 0x240;
`Revision::decode` accepts only macRev >= `AR_SREV_REVISION_9485_11` 1
(`AR_SREV_9485_11_OR_LATER`, the 1.1 tables) — no 1.0 tables exist in
the Linux tree. The EEPROM restore limits are the 9485's:
`EEPROM_DATA_LEN_9485` 1088 with the 4K base first.
`ar9003/initvals_ar9485.rs` is every table of `ar9485_initvals.h` (19
names: 17 transcribed tables of 1148 rows — 16 own tables plus the mac
postamble from 9331 — generated verbatim in file order; the
mac-postamble `#define` is transcribed from
`ar9330_1p1_initvals.h::ar9331_1p1_mac_postamble`, the lowest-ob/db
`#define` is an alias of the in-file low-ob/db table, and the Japan
2484 CCK FIR `#define` points at the `ar9003/initvals.rs` 2p2 table).
`ini::Tables::for_revision` dispatches `ar9003_hw_init_mode_regs` on
the `AR_SREV_9485_11_OR_LATER` branch: `Tables::ar9485` is the 1.1 set
(BB pre array, allmodes radio postamble, no SoC postamble, no fast
clock, no DFS; the SerDes tables are selected on `pll_pwrsave` —
CONTROL set programs the `pll_on_cdr_on_clkreq_disable_L1` table in
both slots, CONTROL clear the `pcie_phy_clkreq_disable_L1` table) plus
`ar9003_tx_gain_table_apply` (modes 0/1/2/3 are the
9485 lowest/high/low-ob/db/high-power tables; mode 4 falls through to
the AR9300 2p2 mixed table; modes 5/6 are the green/green-spur tables;
mode 7 sets nothing and keeps the mode-0 lowest-ob/db default; index
>= 8 is mode 0) and `ar9003_rx_gain_table_apply` (mode 0 is the common
table; modes 1/2/3 are the wo-XLNA table — 2/3 are AR9462-only in Linux
and keep the wo-XLNA default; index >= 4 keeps the common default).
`phy::prepare`/`expected` program the BB pre array and the allmodes
radio postamble. The owner matches `0x0032` as `ath9k-ar9485` and
`0x0037` as `ath9k-ar1111` and requires the BAR the 9485 radio core's
last row (`0x16c44`) needs; the admission record is `N48A` v1
(single-chain) under `ath9k/ar9485-admit-v1-ch<N>-<mac>.bin`, binding
the 1.1 INI preparation. A 2.4 GHz-only board is already refused 5 GHz
by the shared `channel_supported` gate on the map's `opFlags`.
AR9300/AR9580 tables and streams are unchanged. Smokes (written, not
executed):
`smoke_ath9k_ar9485_revision_and_ini_selection` (FNV-1a oracle over
the 648 default-selected 2 GHz HT20 rows and every TX/RX gain mode,
computed from the local Linux headers, plus the SerDes `pll_pwrsave`
selection matrix) and
`smoke_ath9k_ar9485_admission_records_bind_part_channel_and_magic`, plus
`smoke_ath9k_ar9485_mrc_cck_spur_branch` for the AR9485-family MRC-CCK
spur arm below. Delivered after step 1: the AR9485-family MRC-CCK spur
branch (`ar9003_phy.c:252-322`, 20 MHz) — `phy::spur_mrc_cck` runs the
band's EEPROM `spurChans` through `fbin2freq` (five entries, range 10,
`synth_freq` the channel), returns without a write on an empty list, and
the fixed AR9300 list never runs on this chip; the HT40 form (range 19,
`synth_freq` primary ± 10 MHz) is not prepared. The AR9485 has no
`ar9003_hw_set_nf_limits` arm (it keeps the AR9300 limits,
`ar9003_phy.c:1364`), no `ar9003_hw_override_ini` arm (`:685`), and
takes `ar9003_hw_power_control_override`'s generic `AR_PHY_TPC_19`
path (`ar9003_eeprom.c:4944`); its 2 GHz synth selection coincides with
the AR9300 formula at the 40 MHz reference (`ar9003_phy.c:160`).
The source PCI board settings and retained legacy20 RX antenna owner are
implemented. `board::Config::for_pci` derives the six exact
CUS198/CUS230 subsystem matches from the current PCI identity. It carries
GPIO9, margin5, the extra chain0 `alt_mingainidx` RMW and the source
`0x000bbb88` switch mask; that mask remains inactive while manual BT sharing
is closed. Raw RX-gain index0 selects the source GPIO9 fallback on both
0032 and0037. Probe, expected preparation, cold setup and reset all use the
same canonical config. No arbitrary platform pin or factory byte is supplied.

`ar9003::antenna` derives combining capability from raw EEPROM byte124 high
bits11 and keeps the20 exact0032 BT-board matches separate from0037. Default
antenna tracking runs before the BT scanner gate; manual sharing requires an
explicit request and an independently owned coexistence-off fact, neither of
which is inferred from PCI flags. The group2 scanner ports
`antenna.c::ath_ant_comb_scan` and its normal/quick scans, signed RSSI_ctl,
512/256-packet and50ms boundaries, source ratios, LNA/add/subtract selections,
gain/bias values and three consecutive default-antenna mismatches.

The existing EDMA receive call supplies a private copied observation only
after descriptor/profile admission. Rejected CRC, split, aggregate or empty
descriptors supply no observation; no shared Mpdu or raw DMA borrow is widened.
The physical owner retains scanner/logical history across association,
retune, reset and suspend. Old bindings retire before reset reads; fresh
generations require current qualifications and exact register readbacks.
The actual default is captured immediately before reset and restored by
the MAC tail (zero uses the source fallback1). Ordinary FULL_SLEEP does not
promise preservation of the pre-suspend hardware default.

Every new capture/restore/scanner effect executes inside the actual retained
N48A invocation and the existing Native/current PCI access. A failed write,
readback or source check closes the continuation and retains uncertain DMA.
N48A keeps its128-byte v1 wire layout, but the identity now binds canonical
board inputs, raw capability/PCI gates and the whole reachable antenna recipe;
old signatures cannot authorize the expanded program. Fresh measured signed
qualification remains required, with no record or firmware binary committed.

Eleven antenna/controller cases plus two board cases and one admission case
exercise source vectors, actual EDMA admission, current
record/PCI revocation, saved-default readback and retained reset ownership.
They await the final validation pass.
N48A alone keeps manual BT sharing off. The explicit N48D continuation
below composes its separate manual scope (§3.14); broader HT/AMPDU/control-frame
sampling and physical PCI/PHY/system-suspend acceptance remain profile limits.

**Source delta correction.** Group2 has scan-admission delta -9 and
final LNA-selection switch delta -1 (`ar9003_phy.c:1512..1515`,
`antenna.c:335,621,809`). The production scanner and literal
boundary/normal-scan expectations use these values; a source marker in the
N48A identity keeps signatures over an earlier reversed program from
authorizing the current scanner program.

Manual sharing has an explicit serialized native consumer and a separate
N48D complete-program companion (§3.14). It establishes source3WIRE off by
actual writes/readbacks, pauses/rebases the scanner and retains N48D in every
old/new native and host publication token. Linux `init.c:720..728` supplies
the three independent request/capability/coexistence gates; neither asset
presence nor a PCI bit supplies the manual request. This first scope parks
on reset/retune/suspend rather than replaying the enabled state under plain
N48A. Restartable manual cold/reset replay (`ar9003_eeprom.c:3701..3772`)
needs its own qualified transition and actual new-report companion.
Distinct N48P composes source ANI (§3.16) separately from manual N48D; neither
record is upgraded to authorize the combination. Validation is deferred.

**AR9565 (`ar9565_enablement`, in progress — not claimed).** Step 1
(identity and INI, plus owner probe and admission record):
`ar9003::Chip::Ar9565` is PCIe `0x0036`
(`hw.h::AR9300_DEVID_AR9565`, chip_chainmask 1, one chain — Linux
groups it with the AR9485/AR9285/AR9330 in
`ath9k_hw_fill_cap_info`). It has its own macVersion
`AR_SREV_VERSION_9565` 0x2c0, so no macRev split against the AR9300
is needed; `Revision::decode` accepts every macRev (Linux's 9565
branches cover all of them — `AR_SREV_9565_11_OR_LATER` selects the
1.1 set, anything else the 1.0 set), with shipped silicon 1.0
(macRev 0), 1.0.1 (macRev 1) and 1.1 (macRev 2,
`AR_SREV_REVISION_9565_11`). The EEPROM restore limits are the
AR9300's. `ar9003/initvals_ar9565.rs` transcribes every data table of
`ar9565_1p0_initvals.h` and `ar9565_1p1_initvals.h` (17 names: 15
tables of 1088 rows — 14 from 1.0, 1 from 1.1 — and 2 selected aliases,
generated verbatim in file order; the 1.0 mac-postamble `#define` is the
9331 array already transcribed as `AR9462_2P0_MAC_POSTAMBLE`, the 1.0
Japan 2484 `#define` is the 2p2 table; the 1.0 lowest-ob/db `#define`
and every 1.1 `#define` alias are omitted because `Tables::ar9565`
selects the 1.0 constants for both revisions — unselected aliases are
dead code under clippy `-D warnings` — and 1.1 owns only its radio
postamble). `ini::Tables::for_revision` dispatches
`ar9003_hw_init_mode_regs` on the 1.1/1.0 branches:
`Tables::ar9565` is the 1.0 set (1.1 swaps only its radio postamble)
plus `ar9003_tx_gain_table_apply` (modes 0/2 are the 9565 low-ob/db
table, mode 1 the high-ob/db table, mode 3 the high-power table, mode
4 falls through to the AR9300 2p2 mixed-ob/db table, modes 5/6/7 have
no 9565 arm and keep the mode-regs lowest-ob/db value — which is the
low-ob/db table by `#define` — and index >= 8 is mode 0) and
`ar9003_rx_gain_table_apply` (mode 1 is the 9565 wo-XLNA table; modes
2/3 are AR9462-only and keep the common default). `phy::prepare`/
`expected` need no 9565 change (the sys2ant postamble and RX-gain
overrides are empty for this chip). Linux sets no DFS array for the
AR9565, so `dfs` stays empty, and the PCIe SerDes arrays are the
`pciephy_clkreq_disable_L1` table in both slots only when
`pll_pwrsave` enables them (awake on CONTROL+ON_D3, low-power on
CONTROL+ON_D0; `ath9k_hw_init_config` forces 7 for this chip, so the
resolved default sets both, and the 1.1 table `#define`-aliases the
1.0 table). The owner matches `0x0036` as
`ath9k-ar9565` and the admission record is `N65A` v1 (one-chain)
under `ath9k/ar9565-admit-v1-ch<N>-<mac>.bin`, binding the 1p0/1p1
INI preparation. AR9300/AR9580/AR9462 tables and streams are
unchanged. Smokes (written, not executed):
`smoke_ath9k_ar9565_revision_and_ini_selection` (FNV-1a oracle over
the 711 default-selected 2 GHz HT20 rows for each of 1.0 and 1.1, and
every TX/RX gain mode, computed from the local Linux headers, plus
the SerDes `pll_pwrsave` selection matrix) and
`smoke_ath9k_ar9565_admission_records_bind_part_channel_and_magic`.
WoW does not apply (Linux `pci.c` sets `ATH9K_PCI_WOW` only on
`0x0034` subsystems). The per-chip EEPROM board values, noise limits,
PCOEM calibration, saturated RX-IQ refusal and two-spur OFDM branch are
implemented, including live MCI profile duty-cycle application (§3.12).
Calibrated concurrent-TX is linked (§3.12) and awaits validation.
The canonical PCI board/antenna slice is also linked: Linux's generic
0036 row advertises BT_ANT_DIV, while its thirteen exact WB335 1-ANT rows
without that flag suppress the otherwise fixed0xc9 combining capability
(`pci.c:422..486`, `init.c:488..500`). Current PCI identity selects that
suppression; it is part of the revised N65A identity. EEPROM byte124 does
not override AR9565's fixed source0xc9. The actual no-manual-BT board path
preserves source order when clearing LNADIV/RX-protect/BT force-on,
retains fixed fast diversity, and performs the final combining write only
for a capable board (`ar9003_eeprom.c:3739..3801`).

The same native/current-N65A antenna Binding retains AR9565's default
antenna count/history across reset and suspend. Its actual1p0/1p1 base has
bias3; only a valid admitted EDMA MPDU can produce a copied observation,
and three consecutive mismatches change the default. All combining-capable
AR9565 PCI rows also have BT_ANT_DIV, so the source scanner remains closed
without the explicit manual-sharing/coexistence-off owner described above.
No AR9485 group2 algorithm is aliased to AR9565 group3. Source-only cases
cover exact PCI exceptions, board write order, retained/current-cap default
tracking and the actual EDMA admission/revocation boundary; validation is
deferred. Revised N65A keeps its128-byte layout but requires fresh measured
qualification for this complete program and its transitions.

CUS252 is diagnostic-only in `ath9k_init_pcoem_platform`; no additional
GPIO/power delta can be inferred from its name. Explicit N65D composes
the actual local MCI shutdown/permanent producer retirement and distinct
group3 manual program (§3.15), retaining all MCI storage and sources.
Distinct N65P composes source ANI (§3.16) separately from manual N65D, with
validation deferred and no combined-record inference.
Restartable manual reset replay and broader HT/QoS/A-MPDU native profiles
remain software work; physical board/coexistence/PM acceptance stays
external. Source config0xa4c1 disables FTP; no AR9462 N46S program is aliased
to AR9565.

**SerDes `pll_pwrsave` (`ar9003/serdes.rs`, modeled).**
`ah->config.pll_pwrsave` (`hw.h`, u8: CONTROL `BIT(0)`, ON_D3
`BIT(1)`, ON_D0 `BIT(2)`) resolves in `PllPwrsave::resolve`: 1 by
default, 0 for the 17 `ATH9K_PCI_NO_PLL_PWRSAVE` subsystems in
`pci.c` (all AR9485 `0x0032` cards), 7 forced by
`ath9k_hw_init_config` for AR9462/AR9565. Selection in
`ini::Tables::for_revision`: AR9300 programs its table in both slots
unconditionally, AR9580 has no SerDes arrays, AR9485 selects
`pll_on_cdr_on` on CONTROL set and `clkreq` on CONTROL clear (both
slots), AR9462/AR9565 set each slot only on CONTROL plus its ON bit.
Programming is `serdes::configure` (`ar9003_hw_configpcipowersave`):
on restore it sets `AR_PCIE_PM_CTRL_ENA` (`0x4014`) and writes the
latched `AR_WA` word (`0x4004`), then writes the low-power array; on
power-off only the awake array; AR9462 first applies the
L1-entry-latency fix (`0x570c`, from PCI config `0x70c`, written only
when the top byte is `0x17`). The owner resolves `pll_pwrsave` at
probe from the exact subsystem and reads PCI config `0x70c` for
AR9462, calls `configure(..., false, ...)` from `initialize`
(`ath9k_start`) and `configure(..., true, ...)` best-effort from
`remove` (`ath9k_stop`); never from reset or suspend. Smokes
(written, not executed):
`smoke_ath9k_ar9003_serdes_pll_pwrsave_resolution` (the 17
NO_PLL_PWRSAVE subsystems resolve to 0, AR9462/AR9565 to 7, other
AR9485 to 1) and
`smoke_ath9k_ar9003_serdes_configpcipowersave_sequence` (the exact
restore/power-off op sequences, the L1-fix gating, empty slots, and
revoked authority).

SoC/AHB parts (AR9100, AR9330/9340, QCA955x/953x/956x) and the USB
`ath9k_htc` AR9271/AR7010 driver are outside this PCIe driver.
Physical acceptance for the initial profile covers EEPROM, RF calibration,
polled channel/DMA, scan/association/IP traffic and terminal link loss/stop.
