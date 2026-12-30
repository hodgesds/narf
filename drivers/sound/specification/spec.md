# sound — Specification

## 1. Purpose & scope

Owns the sound-card registry, PCM lifecycle, mixer and file bridge. Native
HDA and ACP hardware engines register from `narf-audio`, and VirtIO playback
registers from `drivers/virtio`; the older controller,
codec and software PCM models remain available for existing tests.

The opt-in virtual card (`dummy`, Linux `sound/drivers/dummy.c`) registers
only when the kernel command line carries `snd_dummy.enable=1` (the built-in
form of Linux's module parameter; last token wins), from the Late audio
initcall after the hardware drivers, so it never appears unasked and never
takes a real controller's card index. It is one PCM device ("Dummy PCM",
playback and capture, one substream per direction) whose pointer is a pure
function of elapsed monotonic time at the configured rate: playback writes
are discarded, capture reads silence, prepare rewinds, stop/pause freeze.
Geometry follows Linux's default model (buffer at most 64 KiB, period at
least 64 bytes, 1..=1024 periods, mono/stereo); the format/rate set is the
sound core's finite subset (S16_LE at 44.1/48 kHz, where Linux also offers
U8 and a continuous 5500..=48000 Hz range) and there is no MIDI device
(no rawmidi core).

## 2. Assumptions

Callers hold the authority needed to access a card or its filesystem node.
One hardware lease owns a direction/device pair. Registry locks are released
before invoking a backend; an Arc keeps it alive during the operation.

## 3. Public interface

The sound-card registry, PCM/mixer APIs and ALSA/filesystem bridges remain
the public card-level surface. The unused `codec`, `hda::controller`,
`hda::corb`, `hda::rirb`, `hda::widget`, `intel8x0`, `max98357a`, `rt5645`
and `snd_sof` model modules are retired. `hda::streams` still supplies the
shared stream/BDL types; native HDA and ACP hardware engines live in
`narf-audio` and register backends here.

`register_hardware_card(CardInfo, Arc<dyn hardware::PcmDevice>) -> u32`
assigns a card index. `unregister_hardware_card(index)` prevents new opens
without invalidating outstanding stream leases. It stops the streams of open
files and puts them in the state DISCONNECTED; as in Linux, whoever waits for one
gets `EBADFD` (`ENODEV` from a drain), and every later call on the card's PCM and
control files fails with `ENODEV`, where poll reports `POLLERR | POLLNVAL`.
`default_hw_params(card, capture)` returns a backend's supported starting
configuration.
`register_hardware_card_at(info, backend, Option<BusAddr>)` associates a card
with its physical bus parent. HDA, ACP and VirtIO use this entry point; the
parentless entry point remains available for virtual cards and for USB
Audio (`snd-usb-audio`), whose slots have no `BusAddr`. The static ALSA
device-number layout supports at most eight PCM devices per direction per
card; registration asserts this driver-supplied bound. Control minors are
`card * 32`, playback minors `card * 32 + 16 + device`, and capture minors
`card * 32 + 24 + device` (major 116).

After `sound_fs_initcall`, registration publishes sysfs and procfs immediately;
unregistration removes their card subtree and discovery links. Publication,
teardown and bridge initialization are serialized independently of the registry
lock. Canonical sysfs nodes live under the physical PCI parent's `sound/cardN`
directory, or `/sys/devices/virtual/sound/cardN` for parentless cards.
`/sys/class/sound/*` and `/sys/dev/char/116:*` link to those same nodes.
Cards expose `id`, `number`, `longname`, `subsystem`, and writable `uevent`;
physical cards also expose `device`. Control/PCM nodes expose `dev`, `device`
(the card), `subsystem`, and writable `uevent` with MAJOR/MINOR/DEVNAME.
PCM nodes also expose `pcm_class`. Complete publication emits ADD events
followed by a card CHANGE event, which lets udev mark the card initialized;
teardown emits REMOVE events. Repeated bridge initialization is idempotent.

`PcmDevice: Send + Sync + Debug` provides `open(capture, device)`,
`default_params(capture)`, side-effect-free `capabilities(capture)`, and mixer
`controls/control_info/get_control/set_control`. `PcmCapabilities` describes
finite format/rate/channel sets, period-frame, period-byte (`ANY_BYTES`: none)
and period-count bounds, buffer byte bounds, period-byte alignment, and `batch` — set when the pointer moves
in whole transfer blocks (virtio-snd message completions), which makes
HW_PARAMS report `SNDRV_PCM_INFO_BATCH | SNDRV_PCM_INFO_BLOCK_TRANSFER` so
PipeWire keeps an extra period of headroom. The default restricts negotiation
to the backend's default configuration; native backends override it. Opening a
PCM file reserves the stream and configures nothing: `default_params` come with
the first read or write of a program that has set none.
`PcmHardware: Send + Debug` is an exclusive lease with `configure(HwParams)`,
`prepare`, `start`, `stop`, `pointer` (cumulative frames), `write`, `read`
(byte counts), and `drain`. Its Drop must stop DMA or retain its storage.

`open_playback/open_capture` return the existing PlaybackStream/CaptureStream
wrappers, delegating hw_params/prepare/start/stop/pointer/read/write/drain to
the native lease. A full output ring or empty input ring returns zero bytes;
the caller waits and retries. Invalid format/geometry returns InvalidParams;
an occupied endpoint returns DeviceBusy; failed devices and xruns return
BadState. Recovery is stop then prepare before restarting. Unsupported mixer
controls return NoSuchControl, and invalid values return OutOfRange.
Software-only registered cards retain their synthetic test behavior.

`mixer(card)` delegates control enumeration, reads and writes to the hardware
backend when one exists. It must not report synthetic controls for native cards.
A Master Playback Switch write through `mixer::set` also reports the mute state
to the LED trigger engine (`Trigger::AudioMute`), so the Elan `elan:red:mute`
LED follows mixer mute (Linux `sound/core/control_led.c`). A Capture Switch
(`ControlKind::MicMute`, registered only for cards with a mic) write through
`mixer::set` likewise reports the mic-mute state (`set_audio_micmuted`), so the
`audio-micmute` trigger module follows mixer mic-mute — the same Linux
`sound/core/control_led.c` Mic Capture Switch watch.

`sound_fs_initcall` publishes `/dev/snd`, sysfs and procfs card information.
Per card, `/proc/asound` carries `cards`, `version`, `cardN/id`, `cardN/codec#A`,
`cardN/pcmMx/info` and `cardN/pcmMx/sub0/{info,hw_params,sw_params,status}`
(x = `p` or `c`). The `sub0` runtime files follow Linux's
`snd_pcm_substream_proc_*_read` layout from the open ALSA runtime: `closed`
without one, `no setup` before HW_PARAMS, `busy` while an ioctl holds it;
lines for state the runtime does not keep (`owner_pid`, `avail_max`,
`tstamp_mode`, `period_step`) are omitted. `cards` follows `snd_card_info_read`
(`"%2i [%-15s]: %s - %s"` plus the long name indented 22 columns, `--- no
soundcards ---` when empty); only lowercase `pcmMp` / `pcmMc` directories
exist. `register_hardware_card_at` keeps ids unique the way
`snd_card_set_id_no_lock` does (`Default` for an empty or `card*` id, then
`_1`, `_2`, ... in hex within 15 characters). A backend may number its PCMs itself (`PcmDevice::pcm_devices`, recorded
at registration; Linux HDA analog 0, HDMI 3, 7, 8, ...): `pcm_devices(card,
capture)` is then the device list that devfs nodes, sysfs endpoints,
procfs directories, PCM_NEXT_DEVICE, PCM_INFO and the PCM open use, with
playback devices 8..15 on minors 2..9 and capture devices 8..13 on
minors 10..15 of the card block. `PcmDevice::control_wire` gives a control its own ALSA device,
index and name (Linux's per-PCM jack, ELD, IEC958 set and channel map);
ELEM_LIST reports and name lookups resolve those ids. `PcmDevice::device_capabilities`
(default: `capabilities`) answers HW_REFINE and HW_PARAMS for the PCM device
the file opened (`pcm_device_capabilities`), so each HDMI PCM follows its own
sink. `PcmDevice::supports(capture, device, params)` (default: true) refuses
combinations of a format, a rate and a channel count that each are in the
capabilities; HW_REFINE and HW_PARAMS drop what no combination is left for.
`PcmDevice::sample_bits` fills HW_PARAMS `msbits` for hardware that uses
fewer bits than the format has. `PcmDevice::{proc_files, proc_text}` are
text files that a driver has under `/proc/asound/cardN/`, in directories if
their names say so (`codec97#0/ac97#0-0`); a card with any has no `codec#A`.
`card_id_from_name` makes a card id of a card's name as Linux's
`snd_card_set_id` does. `PcmDevice` gains three defaulted
hooks: `long_name` (`card->longname`: the second `cards` line and control
CARD_INFO `longname`), `mixer_name` (CARD_INFO `mixername`) and `codec_proc`
(one `codec#A` body per codec address, rendered by the codec driver; a card
whose backend reports none keeps the summary `codec#0`). `components` fills
CARD_INFO `components` (Linux `card->components`; empty without it) and
`pcm_name` gives a PCM device its own PCM_INFO id and name and the `id:` /
`name:` lines of `pcmMp/info` (`pcm_names`; the card's id and name otherwise).
`noninterleaved` (default true) lets HW_REFINE offer RW_NONINTERLEAVED and
report SNDRV_PCM_INFO_NONINTERLEAVED; an interleaved-only device (HDA, as
Linux `azx_pcm_hw`) gets MMAP_INTERLEAVED and RW_INTERLEAVED only.

Each successful PCM open acquires its own exclusive lease after access checks;
lookup/stat do not acquire a hardware lease. Files retain that lease across
calls and release it with the open file object. Per-file async mutexes serialize
operations without disabling interrupts during device waits. Close flush and
fsync drain playback; subsequent writes can start a new prepared stream.
Open prepares backend defaults without starting DMA. Playback writes copy
available samples and start DMA; they return partial byte counts under
backpressure. An underrun is recovered with stop/prepare on the next write.
Capture starts on the first explicit read. Direct kernel callers of a lookup
node retain lazy default initialization on first I/O. Timer waits are
outside IRQ-safe locks and bounded to 1 s for playback progress and 500 ms
for capture progress.

The legacy NARF protocol remains available until a file receives an ALSA ioctl.
A 20-byte little-endian record written to a playback or capture PCM file at
`HW_PARAMS_MAGIC_OFFSET` configures format, rate, channels, period frames
and period count. Mixer files use textual control records. Writing parameters
to a control file only validates them on a temporary stream and does not
configure another file's PCM lease. Capture uses backend defaults unless its
own file is configured, and configuration does not start capture.
Unimplemented ALSA timer/sequencer/hwdep/rawmidi devices are absent from
devfs and sysfs;
the former write-discarding placeholder nodes are not published.

`display_audio` is the display-audio meeting point. Its ELD publication sink
(`build_eld`, `publish_display_audio`, `clear_display_audio`,
`display_audio_snapshot`) is joined by the audio component seam of
`drm_audio_component`: a display driver binds a `DisplayAudioComponent`
(`get_power`, `put_power`, `codec_wake_override`, `get_cdclk_freq`,
`sync_audio_rate`, `get_eld`) with `bind_display_audio_component`, an HDA
codec driver registers a `DisplayAudioCodec` (`pin2port`, `pin_eld_notify`)
with `register_display_audio_codec`, and the display side calls
`notify_pin_eld(port, pipe)`. `acomp_get_eld`, `acomp_sync_audio_rate`,
`acomp_set_codec_wakeup` and `DisplayPower::set` are the HDA-core helpers of
`sound/hda/core/component.c` over explicit halves (`ComponentError::NoDevice`
for `-ENODEV`, `Invalid` for `-EINVAL`). No lock is held across a call into
either half. The Intel display-14+ routes bind a component under
`narf.intel.hdmi14_ext=1`, and the HDA driver's Intel HDMI codec registers
the codec half when it binds to it. The bind order follows
`snd_hdac_i915_init`'s -EPROBE_DEFER: the display driver states at its
registration which display functions it binds a component for
(`register_display_audio_provider`, read with `display_audio_provided`),
and an HDA probe that finds such a display unbound waits for
`DisplayAudioBound`, which `bind_display_audio_component` completes.

### 3.1 Linux ALSA PCM and control ABI

The bridge implements the 64-bit `sound/asound.h` layouts shared by x86_64
and aarch64. Requests dispatch through `FileOps::ioctl_user`; every user pointer,
including nested buffers and channel-pointer arrays, goes through the syscall's
guarded `IoctlContext`. Unknown or malformed request words return ENOTTY without
reading the argument. `pcm_native.c`, `pcm_lib.c` and `control.c` in the local
Linux source are the errno and validation-order references.

PCM exposes protocol/info, HW_REFINE/HW_PARAMS/HW_FREE, SW_PARAMS, STATUS/EXT,
DELAY/HWSYNC/SYNC_PTR, CHANNEL_INFO, PREPARE/RESET/START/DROP/DRAIN/XRUN,
FORWARD/REWIND and interleaved/planar transfer requests. HW_REFINE intersects
backend constraints without configuring hardware. HW_PARAMS leaves SETUP;
PREPARE resets pointers and enters PREPARED. Transfers use bounded staging
storage, report partial progress, and support null playback buffers as silence.
O_NONBLOCK returns EAGAIN when no progress is possible. Xruns require PREPARE
and return EPIPE without SIGPIPE; invalid state returns EBADFD (77).

MMAP_INTERLEAVED uses dedicated zeroed page-backed sample storage serviced into
the hardware lease. Mappings retain the exact allocation; HW_PARAMS/HW_FREE
reject live sample mappings with EBADFD. Invalid data offsets/lengths or RW
access mode return EINVAL. SYNC_APPLPTR is advertised: control-page mmap returns
ENXIO and commits use SYNC_PTR. On x86_64, clients declaring protocol >= 2.0.14
may map the status page read-only; mprotect cannot add write permission.
Aarch64 uses SYNC_PTR for status as well. MMAP commits never implicitly start
the stream. A scheduler sleep pump updates position and readiness; PCM poll
also supplies a 1 ms deadline, and reports IN/RDNORM or OUT/WRNORM according to
avail_min, with ERR for invalid states and xruns.

Control files expose card info/components, element list/info/read/write,
element locks, subscriptions and 72-byte coalesced events, plus PCM device
enumeration/info and power-state queries. HWDEP/RAWMIDI/UMP NEXT_DEVICE
report -1 (no such devices are registered) and HWDEP_INFO/RAWMIDI_INFO
return ENXIO for every device number, as Linux
`snd_hwdep_control_ioctl`/`snd_rawmidi_control_ioctl` do on a search miss,
rather than ENOTTY. Control values and ranges come from
the backend. An unowned unlock is EINVAL, another file's lock is EPERM, and a
duplicate lock is EBUSY. Unknown controls return ENOENT. Native controls without
TLV metadata return ENXIO for TLV requests. A native control whose
`ControlKind::has_tlv` (the channel map) reports TLV_READ | TLV_CALLBACK and
answers TLV_READ from `PcmDevice::control_tlv` (`Mixer::control_tlv`), with
ENOMEM for a short buffer as Linux's callbacks return; its TLV_WRITE and
TLV_COMMAND are ENXIO.

Native controls live on the interface Linux uses for them: HDMI/DP jacks
(`HDMI/DP,pcm=N Jack`) and the headset-button report (`Headset Button`, a
read-only integer carrying the `SND_JACK_BTN_0..3` mask, reported press
then release by the RT711 jack consumer) on CARD, `ELD` on PCM as a read-only volatile BYTES
element whose count is the current ELD length (at most 128 bytes),
`Playback Channel Map` on PCM as eight INTEGER elements in 0..=36
(`SNDRV_CHMAP_*`, `ControlValue::Integers`), and everything else on MIXER:
`ControlKind::{NamedInteger, NamedSwitch, NamedEnum}` are controls that the
card names (`ControlWire::name`) and describes (`control_info`; the items of
an enumeration with `control_items`), as AC'97 mixers differ from chip to
chip. With one or two channels their value is `ControlValue::Integer`, with
more `ControlValue::Integers`; ELEM_WRITE checks it against the range first.
`ControlWire::iface` puts a control on another interface than its kind's.
`PcmDevice::has_fixed_tlv` marks controls with a constant TLV, a dB scale:
they report TLV_READ alone, answered from `control_tlv`.
`IEC958 Playback {Con Mask, Pro Mask, Default}` are IEC958 elements whose
24 status bytes lead the value union (`ControlValue::Iec958`; subcode bytes are
not carried, the masks are read-only) and `IEC958 Playback Switch` is Boolean.
Name lookups match the interface. A backend reports values it
changed on its own (jack sense, ELD) through `control_changed`; byte controls
notify VALUE|INFO.

ELEM_ADD/REPLACE/REMOVE support Boolean, integer, integer64, enumerated, bytes
and IEC958 user controls, including multiple indexed elements and nested enum
names. Controls persist until removed or the card is unregistered; closing an
open description releases its locks. INFO reports lock ownership and PID.
Values, names and TLV storage share an 8 MiB per-card budget. TLV_WRITE returns
1 on change and 0 when unchanged; TLV_READ reports ENOSPC for short buffers.
Subscriptions coalesce VALUE/INFO/ADD/TLV masks and carry REMOVE notifications.

PAUSE preserves queued data and position; RESUME restores the state saved by
`suspend_hardware_card(card)`. Platform drivers call that async hook before
quiescing a card for power management and restore the controller before users
resume. Suspended transfers/HWSYNC return ESTRPIPE (86), and poll reports ERR.
The PAUSE and RESUME capabilities are advertised after parameter negotiation.
An unconfigured PAUSE returns ENOSYS; invalid configured states return EBADFD.
System power-transition orchestration and device reinitialization remain owned
by the native driver and platform power subsystem.

LINK uses the calling process's descriptor table through `IoctlContext::file`.
Linked PREPARE/RESET/START/DROP/DRAIN/PAUSE/RESUME/XRUN validate every member before
triggering any hardware. RW automatic starts include linked peers. A failed
hardware action quiesces the group and publishes XRUN; closing a member stops
survivors. UNLINK detaches a member, returning EALREADY when already unlinked.
Groups retain weak memberships and serialize changes without IRQ-safe guards.
Software grouping does not advertise hardware-synchronous SYNC_START.

SW_PARAMS supports bounded automatic silence and the boundary silence mode.
The PCM layer mirrors changed samples into queued native DMA and fills retired
regions without advancing appl_ptr. A stop threshold at or beyond boundary
permits cyclic playback without application commits; availability can exceed
buffer_size and playback delay can be negative. Ordinary stop thresholds still
produce XRUN. REWIND reports zero frames with NO_REWINDS advertised.

`PcmHardware` supplies `pause`, `reset`, `free_running` and `overwrite` hooks.
Pause retains position and queued data; reset discards application ownership
without changing DMA state; free_running delegates underrun policy to ALSA;
overwrite refreshes cyclic playback slots at an absolute frame offset. HDA,
ACP capture and VirtIO implement the applicable hooks. `PcmSubstream::Paused`
is a distinct state and permits queued transfers while DMA is stopped.

## 4. Invariants

- Native streams use backend-owned coherent DMA, never a Vec address as a
  device DMA address. A Vec/BDL model is only used for synthetic cards.
- Direction, format and state errors are checked before hardware access.
- Stream teardown must not free memory reachable by a running engine.
- No registry/file IRQ-safe guard spans an await.
- A card's driver runs in `domain::SOUND` (`DomainId::DRIVER_3`), whoever calls
  it. `register_hardware_card*` keeps the backend, which must be shared memory,
  behind a wrapper that enters the domain for every call of the card and of its
  streams and for their drop. The text and lists that a call returns are shared.
  A driver's own entry from another domain (power, a codec event of a display
  driver) goes through `domain::call`.
- ALSA streams, links, control clients, locks and user elements are shared
  memory, and so are the frame list and the owner of a mapped PCM buffer.

## 5. Architecture notes

The registry and protocol are architecture-neutral. Register layouts, cache
coherency and interrupt routing are the hardware backend's responsibility.

## 6. Dependencies

Bus, IO, capabilities, scheduler/time, filesystem and hardware implementations.
See [audio](../../../audio/specification/spec.md) for native engine contracts.

## 7. Stage assignment

Stage 5 connects the existing card/PCM/mixer surfaces to native HDA and ACP.
Targeted software PCM, file bridge, format, card and native DMA tests apply.

## 8. Open questions

The remaining ALSA features listed in §3.1, userspace audio-service policy and
multiclient mixing require further implementation and hardware validation.
