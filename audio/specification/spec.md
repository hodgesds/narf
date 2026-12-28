# audio — Specification

> Status: Stage 5 native HDA and Phoenix ACP 6.3 PDM implementation.
> Hardware validation on the target Lenovo laptop remains pending.

## 1. Purpose & scope

Owns the kernel playback/capture API, native HDA controller and codec
routing, Phoenix ACP 6.3 digital-microphone capture, and backend selection.
The sound-card registry, PCM lifecycle, mixer and file bridge live in
[drivers/sound](../../drivers/sound/specification/spec.md).
Mixing, resampling and policy belong to a future userspace audio service.

The implemented native profile is analog HDA, LPCM HDMI/DisplayPort audio
(stereo to 7.1) on AMD GPU HD-Audio, ACP PDM, and SoundWire codecs on the
ACP 6.3 SDW manager (generic codec conversation, §3.2). Compressed
(non-PCM/HBR) HDMI passthrough, user channel maps, vendor smart-amplifier
fixups and DSP firmware execution are outside this profile. PCI identity
alone does not establish which codec or amplifier a laptop contains.

## 2. Assumptions

- PCI enumeration, coherent DMA allocation, timekeeping and the scheduler
  are initialized before controller use.
- A successful probe owns the function and its register/DMA engines.
- Probe brings PCI D1/D2/D3hot into D0 before command/BAR setup; platform
  D3cold power resources must already be available.
- HDA pin defaults and connection lists describe usable analog routes,
  except where a verified codec quirk overrides them (§3.2).
- ACP is 1022:15e2, revision 0x63, multimedia class 0x048000. The ACPI
  companion has a child with _ADR=2 and standard device-properties _DSD
  `acp-audio-device-type=2`; _WOV, when present, must be nonzero.
  The ACP pin configuration must include PDM. Revision, ACPI and pin mux
  checks all matter; 1022:15e3 is the separate HDA function.
- Native controllers use the existing DMA/address-mapping infrastructure;
  this implementation does not establish a new IOMMU isolation proof.

## 3. Public interface

Every native PCI controller attaches its requester DMA domain before bus
mastering. HDA CORB/RIRB and PCM rings, ACP PDM/SoundWire sample buffers,
and AC'97/Ensoniq cyclic rings retain that controller's `DmaDevice`.
HDA intersects GCAP.64OK and preset limits when selecting its DMA mask.
`native_pcm::Ring::{new_for, allocate_for}` take `&DmaDevice`, `HwParams`
and a mask; legacy constructors supply an unscoped test/identity context
and remain refused under translated DMA. `cyclic::Engine::dma` and
SoundWire `DmaRegs::dma` return the controller context for ring allocation.
The SoundWire factory takes a `DmaDevice` shared by its stream engines.

### 3.1 Kernel PCM API

`AudioWriter::open(Cap<AudioStreamCap, Write>, AudioFormat)` selects an active
playback backend. VirtIO retains precedence when available; native HDA
supports S16LE, stereo, 48 kHz through this convenience API.
`submit(&[u8]) -> Result<u64, AudioWriteError>` validates current authority,
copies complete frames into owned DMA with backpressure, waits for completion,
and stops the native output stream. Its result is frames in this submission,
not a cumulative position. HDA accepts submissions longer than its cyclic
buffer. Native HDA `submit_shmem` returns UnsupportedFormat until pinned
shared-memory lifetime management is implemented.
Virtio `submit_shmem` retains a `shmem::Pinned` owner and submits a private
requester-mapped page view through `snd_pci::play_buffer_pages`; the physical
shmem address is never published directly under translated DMA. The view
survives terminal completion or confirmed reset, and failed invalidation
retains the pin. ALSA mmap exports CPU physical frames from staging storage,
independent of device IOVAs.

`AudioReader::open(Cap<AudioStreamCap, Read>)` explicitly starts capture,
preferring ACP PDM over HDA analog input. `format()` reports the selected
format: ACP S32LE stereo 48 kHz; HDA S16LE stereo 48 kHz.
`read(&mut [u8]) -> Result<usize, AudioReadError>` returns completed bytes,
checks capability validity on every polling attempt, and waits at most 500 ms
for the first samples. Buffers must contain whole nonzero frames. Revocation
observed during read stops capture and returns StreamClosed. Revocation does
not schedule an independent stop while a reader is idle. `stop()` and Drop
quiesce DMA. Errors are NoActiveStream, UnsupportedFormat, StreamClosed, Timeout.

`SampleFormat::S32Le` represents signed little-endian 32-bit PCM alongside
the existing S16Le and F32Le variants. Backend support remains explicit.

### 3.2 Native cards and codecs

The unused standalone `acp6`, `codec`, `hda_tests`, `i2s`, `realtek_alc`
and `wm8960` model modules are retired. Native HDA and ACP controller paths
continue to register through the sound-card surface below. Preserved Realtek
identification and quirk tables live in `hda::quirks`. The rescued
pin-quirk table is staged data only and is never consulted by the
live path: none of its keys verified as a codec subsystem ID
(#1496). The live path applies only the re-derived
`VERIFIED_QUIRK_TABLE`, keyed on codec subsystem IDs Linux matches
on `HDA_CODEC_QUIRK`, and the verified per-chip init coef tables
(`CoefOp`: plain writes and masked read-modify-write updates,
Linux `alc_write_coef_idx` / `alc_update_coef_idx`). A quirk
applies only when the subsystem ID and the chip both match. Its
coef sequence runs before enumeration; its pin, connection-list
and preferred-DAC overrides patch the decoded graph after
enumeration (Linux's driver-side caches — no verbs are issued for
them), so the connection-select index a path later sends is the
index into the overridden list. Coef state is volatile across
controller reset, so reinit re-applies the init table and the
quirk sequence; the graph-side overrides survive in the retained
graph.

HDA registers one sound card per usable controller with at most one exclusive
playback lease and one exclusive capture lease. Both directions support
S16LE/S32LE stereo at the codec's advertised analog rates
(44.1–192 kHz from `AC_PAR_PCM` bits 5..10, Linux
`snd_hdac_query_supported_pcm`; 48 kHz fallback when the query
finds none). Buffers contain
2–256 periods, each a multiple of 128 bytes, with total size 4–256 KiB.
Subsystem identity uses the codec root parameter first, then the audio
function group's GET_SUBSYSTEM_ID verb when the parameter is zero or invalid
(modem group only when no audio group exists), as Linux
`sound/hda/core/device.c::snd_hdac_device_init`. It never substitutes a PCI ID.
Analog routing honors verified preferred DACs, reserves hardwired paths, and
selects unused reachable DACs before sharing, following Linux generic parser
`look_for_dac`/`try_assign_dacs`; pin connection-list order cannot alone force
speaker and headphone gain controls onto the same converter.

The generic route enables BIOS-described speakers, line output and headphones;
capture walks from an ADC through selectors/mixers to a microphone/line pin.
Headphone presence disables speaker pins. Mixer controls expose master volume
when the routed converters have output amplifiers, output enable/mute through
pin controls, and headphone presence where supported. Gain never exceeds the
codec's advertised 0 dB offset. Per-route playback controls (Headphone/Speaker
Volume and Switch) apply to their route's converters only; the effective
converter gain is master × route / 87 and the path is muted when either mute
is set, so untouched routes behave exactly like the master-only path. Capture
controls follow the selected input path: Capture Volume drives the ADC's
input amp at the selected input (attenuation from its 0 dB offset), Mic Boost
drives a mic source pin's input amp (from its 0 dB offset up to its maximum
step). The capture source is re-selected from jack state on every 100 ms
jack tick: a plugged presence-capable pin beats an unplugged one, ties break
by class preference (Mic > Line > AUX) then discovery order, and a sense
failure keeps the current selection; the new source takes effect at the next
capture configure, never mid-stream. ACP 3.x and 6.3 PDM cards expose a
software Capture Volume (left/right, 0..87, 87 = unity): their PDM blocks
have no hardware gain stage in-tree, so the card scales the copied S32LE
samples in the read path instead of programming an ungrounded register.

AMD GPU HD-Audio functions (Linux's ATI HDMI NS IDs, `HDA_ATI_HDMI_NS_DEVICES`,
through 0xab40) run without snoop as Linux's `AZX_DCAPS_SNOOP_OFF`: narf DMA
memory is write-back, so the CPU-zeroed CORB/RIRB are written back before the
controller owns them, CORB entries after queueing, RIRB entries invalidated
before reading, and PCM rings write back their BDL/data at reset and after
each playback write or retired-byte clear and invalidate before capture reads
(`DmaBuffer::sync`). Their ATI HDMI codec (0x1002aa01) contributes every
connected digital output pin as an output path; Linux's converter capability
override (any rate, S16/S32, eight channels) replaces the PCM capability
query. Setting up a playback stream follows atihdmi and Linux's generic HDMI
prepare, at hw_params and again at prepare (so the IEC958 non-audio bit is
taken at prepare, as Linux does): zero downmix, per-channel remap mode
(revision 3+), the CEA channel allocation (a user channel map's
`hdmi_manual_channel_allocation` for PCM, otherwise
`hdmi_channel_allocation_spk_alloc_blk` for the channel count and the sink's
ELD speaker allocation), converter channel count, the slot map (the user
map's, stream order for non-PCM, else `hdmi_std_setup_channel_mapping`)
written through the ATI slot verbs (pairs with FC/LFE swapped before
revision 3), `SET_CHANNEL_ALLOCATION` (the hardware's Audio InfoFrame
source), ramp rate 180 for PCM and 0 for non-PCM (revision 3+), HBR enabled
exactly for eight-channel non-PCM (refused on a port without HBR
capability), the converter's DIG1/DIG2 from the IEC958 state, then the
stream format and tag. Non-PCM sets the TYPE bit in both the converter and
the controller's SDnFMT (`snd_hdac_spdif_stream_format`). Playback offers
stereo, 4, 6 and 8 channels up to the PCM's sink's channel ceiling, S32_LE
only while that sink advertises 20/24-bit LPCM, and the 44.1–192 kHz rates
its SADs carry (`snd_hdmi_eld_update_pcm_info`; 48 kHz if none, no 32 kHz);
with no sink the converter's own limits apply. Queried with no PCM named
(`PcmDevice::capabilities` with nothing open) the limits intersect every
attached sink. Analog rates are the codec's `AC_PAR_PCM` set above.

NVIDIA HDMI/DP codecs (Linux `nvhdmi.c`'s `snd_hda_id_nvhdmi`: legacy
0x0008..0x001c and generic 0x0040..0x00a7, a future id probing generic)
contribute every connected digital pin as an HDMI PCM like the ATI codec,
with pin-sense presence and the generic HDMI ELD verbs (no display-driver
audio component exists to take the ELD from, and DP MST dynamic PCMs are
#3517). Prepare follows Linux's generic HDMI core: CEA channel allocation,
converter channel count, ASP slot map on the converter,
`SET_CHANNEL_ALLOCATION`, HBR pin EPT for eight-channel non-PCM, DIG1/DIG2,
and `dyn_pin_out` (idle pins sharing the converter lose their out-enable).
The nvhdmi chmap ops apply: CA 0 is fixed FL/FR, wider layouts remap
freely. The controller runs Linux's `AZX_DCAPS_PRESET_NVIDIA` (coherency
config writes, 2 ms RIRB response delay, no MSI, DMA below 4 GiB, CORBRP
self-clear, 8 codec slots); the other vendors' presets
(`controller_preset`) likewise program TCSEL, snoop and position model per
Linux. TCSEL and the snoop bytes are written again when the controller wakes
(`azx_init_pci`), since the PCI layer puts it into D3 for a system sleep. The pre-0x0008 MCP chipsets (Linux nvhdmi-mcp) are not claimed.

Intel HDMI/DP display codecs (Linux `intelhdmi.c`'s ids and models; the TGL
pin/port map that ADL-P through Nova Lake share) bind only when the Intel
display bound its audio component (`narf_drivers_sound::display_audio`,
`narf.intel.hdmi14_ext=1`), as `alloc_intel_hdmi` requires the i915 binding;
unbound, such a codec gets no verb, path or port. A bound codec gets
`intel_haswell_enable_all_pins` and the DP 1.2 fixup before its widget walk
and before the AFG's D0, one output path per connected digital pin with its
own converter (assigned once, where Linux assigns at PCM open; device entry
0 only), presence and ELD through `snd_hdac_acomp_get_eld` (no pin sense),
and the codec half of the component (`intel_pin2port`, `pin_eld_notify`
marking the jack dirty). Stream setup takes display power with its
codec-wake pulse, `i915_pin_cvt_fixup`, `snd_hdac_sync_audio_rate`, the
standard slot map through `SET_HDMI_CHAN_SLOT`, the audio InfoFrame through
the DIP verbs, HBR and the IEC coding type; display power is returned at
codec suspend.

The PCM layout is Linux patch_hdmi's with atihdmi's `static_pcm_mapping`:
one playback PCM per HDMI pin (`min(num_cvts, num_pins)`, pin i on PCM i) at
the device numbers `get_empty_pcm_device` gives HDMI PCMs (3, 7, 8, 9, then
10, 11, ...), after an analog PCM at device 0 when the controller also has
analog outputs (`PcmDevice::pcm_devices`); a controller without HDMI pins
keeps its one PCM at device 0. An HDMI PCM streams to its own pin's
converter and detaches the others; one playback stream runs at a time. Each
HDMI PCM has its own "HDMI/DP,pcm=N Jack" (CARD interface,
`generic_hdmi_build_jack`), "ELD" (PCM interface at device N,
`hdmi_create_eld_ctl`), IEC958 set (MIXER interface at the PCM's index,
`snd_hda_create_dig_out_ctls`) and "Playback Channel Map" (PCM interface at
device N), placed in the ALSA id space through `PcmDevice::control_wire`.
An HDMI-only codec has no Master controls. HDMI PCM i is named "HDMI i"
(`PcmDevice::pcm_name`), and the card's components list
"HDA:vendor,subsystem,revision" for each codec (`snd_component_add`).

GPU codecs expose Linux's digital-output controls per HDMI PCM, each with
its own state (Linux's per-PCM `hda_spdif_out`):
`IEC958 Playback Con Mask`/`Pro Mask` (read-only), `IEC958 Playback Default`
(`convert_from_spdif_status` into DIG1/DIG2; setting AES0 non-audio selects
IEC 61937 passthrough at the next prepare) and `IEC958 Playback Switch`
(DIGEN). A PCM's state reaches its pin's converter only while the PCM is
open (`snd_hda_spdif_ctls_assign` at open, unassign at close); a closed
PCM's writes are stored for its next prepare. Every PCM's state starts from
the first converter's GET_DIGI_CONVERT_1 with DIGEN set, since no userspace
hook is required to play. `Playback Channel Map` is the pin's and follows
`hdmi_chmap_ctl_put`: ignored without that PCM's stream open, accepted while
open, set up or prepared (applied at once to its port when prepared), EBUSY once running,
EINVAL for positions past `SNDRV_CHMAP_LAST`, for maps no CA carries and (before revision 3) for
maps that split a slot pair. Closing the stream clears it; after a prepare it
reports the standard layout's map (`hdmi_setup_fake_chmap`). Its TLV lists the
CAs the PCM's pin's speakers cover (CHMAP_VAR, or CHMAP_PAIRED with N/A
fillers before revision 3, where an odd layout is ENODEV as in Linux). The primary
port (the one the display overlay reports through) is the first one with a
valid ELD. The ATI codec has no ELD buffer: narf rebuilds one as `get_eld_ati`
does from the speaker allocation, sink info (revision 3+), audio descriptor
and A/V delay verbs, and parses it as `snd_parse_eld`. Pin sense (presence
and ELD-valid) is polled every 100 ms with the other jacks; the ELD is
re-read only when the sense changes or the last read was unusable. A stream
opened outside a PCM (no device named) routes to every port whose monitor
has a valid ELD, detaching the converters of the others, or to every port
with none. The open PCM's port that gains a valid ELD while a stream is
configured is set up again, as Linux update_eld does. Each PCM's jack and
ELD (volatile read-only bytes) notify subscribers when they change; the
display overlay (`display_sink`) reports through the primary port's PCM.
The display side (DCN Azalia
endpoint, ACR, AFMT) is programmed by the amdgpu modeset.

`hda::probe`, `register_pci_driver`, `controller`, `capture_card`,
`play_buffer`, and the legacy codec/period helpers share this runtime.
CORB/RIRB command submission is serialized; unsolicited responses have their
own completion indices. Both polled and async commands have a 100 ms timeout.
A cancelled or timed-out in-flight command poisons the transport until reset,
preventing a late response being mistaken for another command.

`acp63::probe`, `register_pci_driver`, `is_probed`, `capture_card`
publish one capture-only card. It uses S32LE stereo 48 kHz, four periods of
4096–8192 bytes, and at most 32 KiB. PDM DMA addresses a fixed ACP window
translated through 4 KiB scratch-RAM PTEs. It needs no DSP firmware.
`pin_config_has_pdm` recognizes Linux's PDM-capable mux configurations.

The shared ACP PCI id (1022:15e2) dispatches on PCI revision in
`acp63::probe`: 0x63 selects the ACP 6.3 map above; 0x01 selects
`acp3x::probe` (Renoir / Lucienne / Cezanne ACP 3.x), which publishes the
same capture-only contract — S32LE stereo 48 kHz, four periods of
4096–8192 bytes, the same fixed ATU DMA window and scratch-PTE scheme —
with the 3.x generation's PGFSM power-on handshake, CLKMUX select,
external-interrupt block and SRAM PTE base. Any other revision stays
unbound. `acp3x::is_probed`, `acp3x::capture_card` mirror the 6.3 entry
points, and `AudioReader` capture selection falls back 6.3 → 3.x → HDA.
For a system sleep both stop the block, and the PCI layer puts the function into
D3; the resume powers it up from its reset. The sound core pauses the streams
before that (`sleep`), and the resume programs the DMA window and the ring again,
so SNDRV_PCM_IOCTL_RESUME goes on at the same position without a prepare. A
capture that the sound core did not pause ends in an overrun. The SoundWire
manager goes off too. The resume enumerates its bus again,
expects the same codecs under the same numbers, and initialises them and their
jack detection again; when another codec answers, the cards stay down. A paused
SoundWire stream prepares its port and programs its channel again when it goes on.
The Renoir APU's HDA display-audio function (1002:1637) binds through
`HDA_ATI_HDMI_NS_DEVICES`, receiving the ATI HDMI preset's no-snoop
treatment (`ati_hdmi_noncoherent`) like the other ATI HDMI functions.

`acp6::probe/register_pci_driver` are compatibility aliases for ACP 6.3.
The previous generic I2S/RI-upload scaffold is unbound; its direct bring-up
and firmware methods return UnsupportedDevice without touching hardware.

`soundwire` is the MIPI SoundWire bus layer, transport-abstract (one
command frame out, one classified ACK/ignored/timeout response back):
`Bus::enumerate` reads the six DevID registers at the enumeration address,
assigns device numbers 1..=11 through `SCP_DEVNUMBER` and verifies each
assignment, ending cleanly when a DevID read goes unanswered and failing
closed on any other transport error; `read_reg`/`write_reg` carry
peripheral register access (broadcast writes permitted); the stream
surface programs a data port's transport parameters (`DPn_BLOCKCTRL1`
word length, `DPn_SAMPLECTRL1/2` sample interval), writes `DPn_PREPARE`
and polls its NotFinished bits under a bounded wait, then sets
`DPn_CHANNELEN` to enable and clears it to disable, clearing
`DPN_PREPARE` on deprepare. Interrupt dispatch consumes the
pending SCP interrupt (`Bus::handle_alert`: read SCP INT1, decode
parity/bus-clash/impl-def, acknowledge the fired bits by writing
them back, and report impl-def only when unmasked in SCP
INTMASK1, as Linux's `sdw_handle_slave_alerts` does);
`Bus::enable_impl_def_interrupt` programs the INTMASK1 impl-def
bit. Port/cascade dispatch is not implemented yet. Streams are
configured while stopped;
glitchless bank switching mid-stream is out of scope. SDCA register
access at or above 0x8000 is paged through SCP_ADDRPAGE1/2 (Linux
`sdw_fill_msg`); peripherals that declare no paging support (RT711)
address their verb registers directly.

`acp63_sdw::probe`, `register_pci_driver`, `is_probed`, `capture_card`
bind the ACP 6.3 function's SDW0 manager for pin configurations without
PDM (the PDM probe declines those, and this driver is the next candidate
for the function under the candidate-walking dispatcher
(bus/src/driver_match.rs `probe_all`, on main; PR #852 was SDHCI probe
arbitration, unrelated — it is not the dispatcher). Configurations where PDM and SoundWire coexist compose
through the PDM probe instead: after claiming the function it calls
`acp63_sdw::bind_composed`, which runs the manager init + enumeration
on the already-powered block and publishes any codecs found alongside
the PDM capture card (#871); SDW presence on a PDM wiring is
enumeration, not a pin bit, and a failed composition just means
PDM-only. Probe powers the ACP up, initialises the manager (enable,
bus reset, 50×10 frame shape, interrupt masks), enumerates, and
publishes one sound card per enumerated codec through the registry,
selecting the codec profile per peripheral from its SoundWire ID
(`soundwire::profile_for`): RT711 gets DP3 playback with DP4 + DP2
capture, RT1316 gets DP1 playback with DP2 capture, and anything
else keeps the generic profile (DP1 sink + DP1 source, stereo S16LE
48 kHz). Vendor init runs at attach before the card is published —
RT711 I/O init (HDA-verb-over-SoundWire sequences, jack setup) and
RT1316 I/O init (SDCA blind-write table) — and a failed init fails
the bind closed with no half-initialised card published. A bus with
no answering codec publishes nothing. The RT711 jack state machine is interrupt-driven: an SCP INT1
impl-def alert arms 250 ms deferred work that runs
`soundwire_rt711::jack_detect` (pin sense plus combo-jack
auto-detect status), with the polled `jack_detect` kept as the
fallback where no interrupt can arrive; the ACP binding runs the
service loop per RT711 card and reports plug/unplug to the mixer
jack sink. The RT1316 smart-amp power/mute sequences
(`soundwire_rt1316::amp_enable` / `amp_disable`) are available to
consumers; RT711 clock configuration (`clock_config`) is implemented
but not yet wired into stream setup (see #1606). The card
implements the PCM lifecycle against the bus (configure/prepare/enable/
disable/deprepare) and moves PCM payload through the ACP SDW DMA engine
(`acp63_sdw_dma::SdwDma`, installed on each card at probe): one ring
per lease, per-stream DMA channel programming, counter/pointer
accounting in frames, wrap/xrun discipline, and failed-stop retention.
A full stop invalidates prepare on both layers (restart needs a fresh
prepare); pause/resume preserves queued samples and position. Each
card owns one TX/RX channel pair of SDW0's six DMA streams (card 0:
TX0/RX0, card 1: TX1/RX1, card 2: TX2/RX2), so playback and capture
on one card run concurrently on different channels; a second start of
the same stream still fails `DeviceBusy` (per-stream claim). A fourth
codec has no DMA channel left and binds engine-less. Cards without an
engine (generic transports) still report `BadState` for payload
reads/writes.
The SDW DMA register map is grounded in Linux
`sound/soc/amd/ps/ps-sdw-dma.c` (#1337, torvalds/linux `a91337fb5e8e`,
2026-11-06): per-stream ring/FIFO/DMA-size/watermark/position/enable
registers, ATU group 2 with the SDW PTE table at scratch + 0x400, and
the enable/status handshake. It is NOT the PDM channel block the #870
lane first programmed. What remains is validation on silicon (Phoenix
ACP 6.3, SoundWire-only pin config: playback and capture each moving
real samples through the published SDW card); until then the grounded
map is still unproven on hardware. SDW1 binding and per-stream IRQ
wiring (`ACP_EXTERNAL_INTR_CNTL` bits) are separate follow-ups.

Intel SoundWire links are not bound here: in the tree's platform model
they are owned by the audio DSP (SOF). Slice 1 of the SOF programme
(#869) is selection only: `drivers/audio/hda/src/sof.rs` reproduces
Linux `snd_intel_dsp_driver_probe` (class triple, config-table
policy, NHLT DMIC/SSP summary, `dsp_driver` override) and the
per-generation platform table (SKL..PTL: IPC3/IPC4, firmware and
topology paths), the NHLT is parsed at boot, and probe logs the
decision. There is still no firmware load, topology, IPC or link
enumeration. A DSP-configured Intel function (PCI class 040380)
still binds as legacy HDA for its analog/HDMI codec; its DSP-owned
DMIC/SoundWire/SSP links do not work. A DSP-only function (PCI
class 040100) has no legacy HDA link to bind and is refused, with a
console note naming the platform, the Linux selection and the
firmware path a DSP body would load. Binding the links is #869,
not a gap in the bus layer, which is controller-agnostic.

**AC'97 and AudioPCI.** The PCI sound cards from before HD Audio, which
virtual machines still offer, are ports of Linux v6.8. Each registers one
card with Linux's driver name, PCM device numbers, control names and
`/proc/asound/cardN` files.

- `narf-drivers-audio-ac97` is the codec side for any AC'97 controller:
  `Codec::bring_up` over a controller's `BusOps`, the slot allocation of
  `ac97_pcm.c` (`Bus::{assign, open_stream, close_stream}`), the generic and
  the chip-specific controls, board tuning, `codec97#0/` proc files, and
  `CardBus`, which answers the mixer half of `PcmDevice`.
- `narf-drivers-audio-intel8x0` drives Intel's ICH to ICH7 and 440MX, and the
  AC'97 functions of AMD, SiS, nVidia (nForce) and ALi. Playback has two to
  eight channels, 20-bit samples on the ICH4 and later, and 88.2/96 kHz in
  stereo where codec and controller can; further streams are the microphone
  and second converters and the digital output. A board without a known clock
  has it measured at probe, except under a hypervisor.
- `narf-drivers-audio-ens137x` drives the Ensoniq AudioPCI: ES1370 with its
  AK4531 mixer, and ES1371, ES1373, CT5880 and EV1938 with an AC'97 codec and
  a sample rate converter for each channel. PCM 0 is the front DAC and the
  ADC, PCM 1 the other DAC. On the ES1370 the ADC and DAC2 have one clock:
  while one of them has a rate, HW_REFINE offers the other nothing else.
  (Linux plays the second at the first one's rate.)

Both sit on `narf_drivers_audio_core::cyclic`: a driver implements `Engine`
(limits, converter set-up, DMA start and stop, position) for its streams, and
`cyclic::open` hands out leases that keep the buffer and count frames. A lap
that nobody looked at is an xrun. The interrupt line is INTx
(`narf_power::pci_intx`); without one, the service timer moves the streams.
Across a system sleep a paused stream keeps its place: resume restores
the controller, the codecs' registers and the DMA pointers. When a driver is
detached (`pci_card::Cards::remove`), the card leaves the sound core, its DMA
stops and its interrupt handler goes; a program that still has a stream or the
mixer open gets errors, and none of its calls reaches the hardware. What waits
on a codec is under a `DeviceLock`, with interrupts on. Port BARs are reached on
x86_64 only: on aarch64 the AudioPCI does not bind, and of the intel8x0
controllers only Intel's from the ICH4 on do. MIDI and joystick ports are not
covered. Both are built in only.

### 3.3 Registration and service

The registered `PcmDevice::capabilities` supplies ALSA negotiation constraints.
HDA exposes S16LE/S32LE, the codec's analog rates (HDMI/DP rates
from the sink ELD), stereo analog, 128-byte period alignment and a
4–256 KiB buffer. ACP 6.3 exposes its implemented S32LE, 48 kHz stereo,
512–1024 frame periods, four periods and 16–32 KiB buffer. Refine queries
are side-effect-free; actual configuration still validates in the engine.

Crate layout: `narf-audio` is the PCM subsystem facade. The native
controller drivers are separate dual-build crates it depends on and
re-exports, so `narf_audio::{hda, hda_codec, acp3x, acp6, acp63,
acp63_sdw, acp63_sdw_dma, soundwire, soundwire_rt1316, soundwire_rt711}`
paths are unchanged: `narf-drivers-audio-hda` (HDA controller + codec;
its PCI match table is `narf_drivers_audio_hda::ids`, compiled in both
builds) and `narf-drivers-audio-acp` (ACP PDM + SoundWire). Both share
`narf-drivers-audio-core` (`native_pci` power-on, `native_irq` routing,
`native_pcm::Ring`, `native_firmware` ACPI queries), which is always
built-in. Either driver also builds as a registration-only loadable `.ko`
(`cargo narf build build-module --package <crate> --no-default-features
--features module`, `target_domain=input`) whose probe returns
`-ENOSYS` until the device datapath ABI covers a PCM device.

Subsystem initcalls register PCI probes; late init publishes native cards
through the sound file bridge. Capture is never started by enumeration.
HDA and ACP register their actual bus address with the sound registry, so
their sysfs card parent resolves to the same PCI device as bus enumeration.
VirtIO sound also registers through that registry from its probe; its
implemented playback stream is accessible through `/dev/snd` as well as the
kernel convenience API. An exclusive file PCM lease prevents concurrent
kernel convenience submissions from changing that stream's configuration.
Owned MSI-X/MSI routing is used for HDA when available. ACP uses firmware
INTx. A direct _PRT GSI can join an existing compatible shared vector;
named interrupt-link routes fall back to polling. A 2 ms service timer
handles DMA accounting even without IRQ routing; jack refresh runs at 100 ms.

HDA command and power model (Linux `codec_exec_verb`, `azx_rirb_get_response`,
`azx_runtime_suspend`/`resume`). `IntelHda::send_verb` wakes a parked
controller (`ensure_active`, Linux `snd_hda_power_up_pm`), then runs the
command under the command lease, which a synchronous caller waits for
(bounded) instead of failing `Busy`. A command that finds the controller
parked under the lease is refused with `HdaError::Suspended` and wakes it
again; `send_verb_async` (the jack service) never wakes one and returns
`Suspended`. `Card::open`, `refresh_hdmi` and `refresh_jacks` wake the
controller before sensing pins. Power follows Linux runtime PM: an open PCM
holds a power reference (`power_up` at open, `power_down` at close, Linux
`snd_hda_power_up_pm` / `_down_pm`), every command and reference drop marks
the controller busy, and the autosuspend service (`autosuspend`) parks it
(codecs D3, then link reset) once it has been idle for `autosuspend_ms`
(10 s, Linux `power_save`) with no reference and no running stream; a controller
without Linux `AZX_DCAPS_PM_RUNTIME` (`ids::runtime_pm`; 1002:1640, the ICH
parts, the older ATI HDMI functions) suspends only its codecs (D3) and stays
up, and the next command or jack event resumes the codecs first. The autosuspend park arms
WAKEEN for every codec slot (`azx_runtime_suspend`); while parked, the
autosuspend service checks STATESTS under WAKEEN every 100 ms (the link is in
reset with the function in D0, so no PME or interrupt can arrive) and a codec
state change wakes the controller, which disarms WAKEEN and re-reads every jack.
`/sys/module/snd_hda_intel/parameters/` (`audio::hda_params`, 0644) carries
`power_save` (seconds; `hda::set_power_save` applies a change to every probed
controller through `IntelHda::apply_power_save`, `snd_hda_codec_set_power_save`:
0 or less is `pm_runtime_forbid`, which wakes a parked controller and suspended
codecs at once, after which `autosuspend` answers `Held` and the service sleeps
until a new delay; a delay is `pm_runtime_allow`, its clock restarted on an
awake controller) and `power_save_controller` (`N` makes a runtime-PM
controller suspend only its codecs, as `azx_runtime_idle` refuses).
Before D3 every converter still assigned a stream is cleared
(`hda_cleanup_all_streams`: stream id and format 0). A stop
with the PCM still open does not park it. Polled jack detection marks it
busy every 1.5 s and so keeps it up, as Linux jackpoll does. System suspend
(`HdaSystemPm`, Linux `azx_suspend` after `snd_pcm_suspend_all` and the codec
PM) parks the controller whatever runtime PM holds: every stream's DMA stops
and the stream must be prepared again (HDA has no PCM resume), codecs not
already suspended go to D3, WAKEEN stays unarmed; only a stream that will not
stop fails it. From then to the system resume no runtime wake (a codec wake, a
command) takes the controller out of its park, as runtime PM is disabled for a
suspended device in Linux; the resume sets every controller up again, whatever
state it seems to be in, since the sleep may have cut the power. One that fails
is logged and reported, and the others still resume (`dpm_resume`). Park and wake
serialise on a PM lock, the park runs
under the command lease and sets `suspended` before the reset, and the
wake restarts the link and command I/O under the lease before the codecs
are re-initialised with ungated commands. A command that times out or is
cancelled poisons the transport; the next command, or `ensure_active`,
restarts both rings (`init_cmd_io`, after `snd_hdac_bus_stop_cmd_io` /
`snd_hdac_bus_init_cmd_io`, GCTL.UNSOL included) and a synchronous command
is retried once, so one lost response never disables the controller. A
command engine found stopped with the link in reset outside a park (a
function reset or power loss) marks the controller parked for a full
re-initialisation.

Probe follows `snd_hdac_bus_reset_link` (STATESTS cleared while the link is
up, 1 ms in reset, 1.2 ms for codec wake) and `azx_probe_codecs`: the vendor
id of every slot in the codec mask (four slots) is read first, a slot that
does not answer is dropped and the controller reset, then the answering
codecs are enumerated. The AMD platform controllers 1022:1457, 1022:1487
and 1022:15e3 (`HDA_AMD_*_DEVICE`, `amd_sb_preset`; Linux
`AZX_DCAPS_PRESET_AMD_SB`) get ATI snooping and `AZX_DCAPS_RETRY_PROBE`: a
codec whose enumeration times out keeps the device and retries the bring-up
once a second, up to 59 more times. A link with no codec is not retried: as
Linux (`no codecs found!`) it comes up and registers a card without PCMs or
controls. A registered HDA card is named as Linux `azx_create` and
`snd_card_register` name it: driver `HDA-Intel`, the driver type's short name
(`card_short_name`: "HDA ATI HDMI", "HD-Audio Generic", "HDA Intel", "HDA
Intel PCH"), the id its last word (`card_id`, made unique by the registry,
so "HDMI", "Generic", "Generic_1"), the long name "<short name> at 0x<BAR> irq
<n>", the mixer name "<vendor> <chip>" of the first AFG codec, and
`codec#A` opening with `print_codec_core_info`'s header. The free-running playback position adds
the ring wraps the elapsed time implies at the stream's own rate. An SDnLPIB
at or past the buffer size reads as 0 (Linux `azx_get_position`; the spec
counts LPIB "from 0 to the value in CBL"), a lap's end, never an xrun. HDA
PCMs offer interleaved access only (`azx_pcm_hw`).

ALSA stream hooks preserve DMA position and storage across pause/resume. HDA
supports rewriting queued cyclic slots and delegates stop-threshold/silence
policy to ALSA in free-running mode; raw native clients retain underrun checks.
ACP restarts its physical counter baseline while retaining logical position.
RESET discards application ownership without stopping the controller.
Platform power callers use `suspend_hardware_card` before powering down and
must restore controller programming before ALSA RESUME.

## 4. Invariants

- Every stream owns coherent DMA and its hardware lease. Buffers are freed
  only after STOP acknowledges, or after controller reset establishes
  quiescence. Failed stop/reset retains storage rather than exposing freed
  memory to DMA.
- Playback writes only reclaimed/free slots; capture reads only completed
  slots. Capture validates against the pre-copy consumer position again
  after copying to detect overwrite races.
- Underrun/overrun stops the stream and requires stop/prepare recovery.
  HDA rejects a position sample gap long enough to hide a whole ring wrap
  outside free-running mode; an LPIB reading of CBL is the end of a lap.
- No HDA command is posted into a parked controller's rings, and nothing
  walks a parked controller's RIRB: the `suspended` check runs under the
  command lease, and the park sets it under the same lease.
- A command-transport failure is recoverable: the rings restart before the
  next command; only a function that reads all-ones fails it.
- No IRQ-safe lock crosses an await. Synchronous register waits use the
  scheduler's bounded responsive polling; timer waits release all guards.
- IRQ handlers acknowledge their device sources and report unhandled shared
  interrupts correctly. Teardown masks sources, removes and synchronizes
  the handler before releasing its cookie or vector. A vector still used by
  another shared-line handler is retained.
- Codec amp capabilities inherit from the AFG unless overridden. Malformed
  or cyclic connection graphs are bounded and cannot cause unbounded walks.

## 5. Architecture notes

x86_64 uses MSI-X, MSI or firmware-routed IOAPIC INTx. AMD HDA enables the
Linux AMD-SB PCI snooping bits. ECAM and BAR access use mapped addresses.

aarch64 compiles the same native DMA/codec implementation and runs fake-device
tests. MSI-X uses the bus ITS mapping; ordinary MSI and INTx fall back to
polling. Physical Phoenix is an x86_64 target.

## 6. Dependencies and references

Consumes bus, capabilities, IO/DMA, scheduler, time, interrupts, ACPI/AML and
drivers/sound. Supplies kernel clients and the sound file bridge.

Ported from Linux v6.8:
- sound/pci/ac97/{ac97_codec,ac97_patch,ac97_pcm,ac97_proc}.c;
- sound/pci/intel8x0.c, sound/pci/ens1370.c and sound/pci/ak4531_codec.c.

Implementation checked against local /usr/src/linux:
- sound/hda/controllers/intel.c (AMD IDs and snooping);
- sound/hda/core/controller.c and stream.c (command/stream engines);
- sound/hda/codecs/generic.c (routing, amps and jack handling);
- sound/soc/amd/ps/pci-ps.c, ps-common.c, ps-pdm-dma.c, ps-sdw-dma.c, acp63.h;
- include/sound/acp63_chip_offset_byte.h.
The SDW DMA channel programming is grounded in Linux
`sound/soc/amd/ps/ps-sdw-dma.c` (#1337; torvalds/linux `a91337fb5e8e`,
2026-11-06), including the per-stream register tables and the ATU
group-2 PTE layout; silicon validation of that programming is still
open (§3.2).

## 7. Stage assignment and verification

Stage 5 native analog output/input and digital-microphone foundations.
Targeted tests cover full fake-HDA initialization and command/PCM paths,
unsolicited replies interleaved with commands, selector cycles, capture,
ACP address translation/counter rollover/overrun and failed-stop retention,
and ACP SDW DMA per-stream ring layout (TX0/RX0), counter/pointer
accounting, capture wrap, failed-stop retention, per-stream
arbitration with concurrent playback+capture, and lease-level
playback/capture movement through the engine (including concurrent
leases on one card).
QEMU intel-hda with hda-duplex exercises playback across ring wrap, capture
DMA progress and capture-capability revocation. These are software/emulator
proofs, not evidence of audible playback or microphone quality on Lenovo 50ee.

## 8. Open questions

Physical validation must establish the actual HDA codec, BIOS route quality,
jack behavior and whether speaker amplifiers need a model-specific quirk.
HDMI/DP audio and system/runtime power transitions are implemented
(§3.2/§3.3); their remaining work is silicon validation and the DP MST
dynamic-PCM programme (#3517). SoundWire follow-ups to #780 remain:
Intel DSP/SOF-owned SoundWire links (#869) — selection/platform
table landed (slice 1); SOF firmware load, topology and IPC do not
exist in-tree yet. First DSP-body target is the ADL/TGL cAVS
generation (IPC3, `sof-adl.ri`/`sof-tgl.ri`) unless Daniel picks
otherwise; firmware binaries are build-time imports, never
committed. The vendor codec profiles (jack/amp
sequences) beyond the generic conversation landed in #1514 (RT711
jack, RT1316 smart-amp); their remainders — RT711 DC-offset
calibration, headset buttons, clock-config wiring, RT1316 BQ params,
SDCA reads, SDW interrupt dispatch for jack detection — are tracked
in #1606. The ACP SDW DMA payload engine has landed (#870) and its
channel programming is grounded in the Linux `ps-sdw-dma.c` register
map (#1337); validation on silicon (playback and capture moving real
samples) is still open, as are SDW1 binding and per-stream IRQ wiring
(see §3.2). PCM pause/resume preserves DMA buffers and position.
The shared sound bridge supplies Linux ALSA ioctl/mmap/poll for the registered
native endpoints, subject to its documented feature limits.
