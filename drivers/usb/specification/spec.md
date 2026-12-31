# narf-drivers-usb — USB host controllers and class drivers

## Sources (public only)

Class and host-controller code uses the public standards below. Since NARF's
2026-05-20 relicense to GPL-2.0-or-later, explicitly identified driver paths
also consult upstream Linux GPL sources.

### EHCI host controller (USB 2.0)
- "Enhanced Host Controller Interface Specification for Universal
  Serial Bus", Revision 1.0, March 12, 2002 (Intel).
  <https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/ehci-specification-for-usb.pdf>

### OHCI host controller (USB 1.1)
- "OpenHCI — Open Host Controller Interface Specification for USB",
  Release 1.0a, September 14, 1999 (Compaq / Microsoft / National
  Semiconductor).
  <https://composter.com.ua/documents/ohci_specification.pdf>

### UHCI host controller (USB 1.1)
- "Universal Host Controller Interface (UHCI) Design Guide",
  Revision 1.1, March 1996 (Intel).
  <https://ftp.netbsd.org/pub/NetBSD/misc/blymn/uhci11d.pdf>

### xHCI host controller

- **eXtensible Host Controller Interface for Universal Serial Bus
  (xHCI), Revision 1.2** — Intel. Public document.

### USB Mass Storage (BOT)

- **Universal Serial Bus Mass Storage Class Bulk-Only Transport,
  Revision 1.0** (Sep 1999) — USB-IF. Public.
- **SCSI Block Commands - 3 (SBC-3)** — for the embedded SCSI
  command opcodes (`READ(10)` / `WRITE(10)` / `INQUIRY` /
  `READ CAPACITY(10)`, and the `(16)` forms for > 2 TiB media).
- **SCSI Primary Commands - 4 (SPC-4)** — `REQUEST SENSE` and the
  fixed-format sense data (sense key / ASC / ASCQ) used for error
  reporting and the retry policy.

### USB HID

- **Device Class Definition for Human Interface Devices (HID),
  Version 1.11** — USB-IF. Public.
- **HID Usage Tables, Version 1.5** — USB-IF.

### USB Video Class 1.5

- **Universal Serial Bus Device Class Definition for Video Devices,
  Revision 1.5** (March 16, 2012) — USB-IF. Public.
  §3.1 (class triple), §3.7 (VC class-specific descriptors:
  HEADER, INPUT_TERMINAL camera, OUTPUT_TERMINAL, PROCESSING_UNIT,
  EXTENSION_UNIT), §3.9.2.1 (VS INPUT_HEADER), Annex A (terminal
  type codes).
- **Universal Serial Bus Device Class Definition for Video Devices:
  Uncompressed Payload, Revision 1.5** — USB-IF. Public. §3.1.1
  (FORMAT_UNCOMPRESSED + Format-GUID byte order), §3.1.2
  (FRAME_UNCOMPRESSED).
- **Universal Serial Bus Device Class Definition for Video Devices:
  Frame-Based Payload, Revision 1.5** — USB-IF. Public.
- **Universal Serial Bus Device Class Definition for Video Devices:
  Stream Based Payload, Revision 1.5** — USB-IF. Public. §2.1
  (payload header — FID/EOF meaningful only per `bmFramingInfo`
  D0/D1), §2.2 (packet-oriented iff `dwPacketLength` non-zero, else
  byte-oriented; empty (micro)frames legal mid-stream), §3.1.1
  (24-byte `VS_FORMAT_STREAM_BASED` descriptor).

### UVC payload header (1.5 §2.4.3.3)

- **UVC 1.5 §2.4.3.3** "Video and Still Image Payload Headers" —
  USB-IF. Public. Bit Field Header layout (FID toggle, EOF, PTS
  flag, SCR flag, payload-specific bit D4 — assigned by the
  individual payload specification, NOT reserved — SI flag, Error,
  EOH). The header is shared across format classes: frame-based
  and temporally-encoded formats use this same header.
- **UVC 1.5 §2.4.3.4** "Source Clock Reference and Presentation
  Time Stamp" — USB-IF. Public. PTS = LE 32-bit; SCR = LE 32-bit
  SOF tick + 11-bit clock counter packed across 6 bytes.
- **UVC 1.5 §2.4.3.7** "Data Format Classes" — USB-IF. Public.
  Frame-based formats require FID; temporally-encoded formats
  (H.264, VP8) require EOF and the EOS slice marker; stream-based
  formats leave FID/EOF optional.
- **UVC 1.5 §4.3.1.1** "Video Probe and Commit Controls" — USB-IF.
  Public. Version fields carry the payload-format-spec minor
  version (1–255); the host inits them to zero on the first Probe
  SET, the device returns its preferred version plus its supported
  [min, max] range, and the host may only pick a preferred value
  inside that range (host must not alter min/max).

### USB CDC (Communications Device Class)

- **USB Class Definitions for Communications Devices, Revision 1.2,
  Errata 1** (USB-IF, November 2010 / errata July 2012). Public.
  Common chapters: §3 (CDC architecture overview), §5.2 (Functional
  Descriptors — Header / Union / Country Selection), §5.3 (Class-
  specific interface descriptors), §6.2 (Common class-specific
  requests).
- **USB CDC Subclass Specification for PSTN Devices, Revision 1.2**
  (USB-IF, February 2007). Public. §3.6.2.1 (ACM Functional
  Descriptor + bmCapabilities), §6.3.1 (`SEND_ENCAPSULATED_COMMAND`),
  §6.3.10 (`SET_LINE_CODING`), §6.3.11 (`GET_LINE_CODING`), §6.3.12
  (`SET_CONTROL_LINE_STATE`), §6.5.4 (`SerialState` notification).
- **USB Network Control Model (NCM) Specification, Revision 1.0
  with Errata and Adopters Agreement** (USB-IF, September 2010 /
  errata March 2014). Public. §3.2 (NTB-16 framing — NTH16 + NDP16
  + datagrams), §3.3 (NTB-32 framing), §6.2.1
  (`GET_NTB_PARAMETERS`), §6.2.4 (`GET_NTB_INPUT_SIZE`), §6.2.5
  (`SET_NTB_INPUT_SIZE`), §7 (NCM Functional Descriptor).
- **USB Ethernet Control Model (ECM) Specification, Revision 1.2**
  (USB-IF, February 2007). Public. §5.4 (Ethernet Networking
  Functional Descriptor), §6.2 (class-specific requests).

### USB DFU (Device Firmware Upgrade)

- **USB Device Class Specification for Device Firmware Upgrade,
  Version 1.1** (USB-IF, 5 August 2004). Public, usb.org. §3.1
  (class triple — class 0xFE, subclass 0x01, protocol 0x01/0x02
  for runtime / DFU mode), §4.1.3 (DFU Functional Descriptor —
  bmAttributes / wDetachTimeOut / wTransferSize / bcdDFUVersion),
  §4.1.4 + §6.1.2 (state machine + status block layout), §5
  (class-specific requests: DETACH, DNLOAD, UPLOAD, GETSTATUS,
  CLRSTATUS, GETSTATE, ABORT).

### USB Audio Class 1.0

- **Universal Serial Bus Device Class Definition for Audio Devices,
  Release 1.0** (March 18, 1998) — USB-IF. Public document.
  §4.3.2 (AC interface header + topology unit descriptors), §4.5.2
  (AS interface descriptors), §A.5/A.6 (subtype tables), §A.7
  (terminal type codes).
- **Universal Serial Bus Device Class Definition for Audio Data
  Formats, Release 1.0** (March 18, 1998) — USB-IF. Public.
  §A.1.1 (format tags), §A.2 (format type codes), §2.2.5 (Type-I
  PCM format descriptor layout).

### Qualcomm WCN6855 Bluetooth over USB

- **Linux `drivers/bluetooth/btusb.c`** — GPL-2.0-only, Qualcomm USB setup
  path: vendor requests `GET_TARGET_VERSION` / `CHECK_STATUS`, split
  control-header + endpoint-2 bulk firmware download, WCN6855 ROM table, and
  runtime rampatch/NVM naming. Consulted under NARF's GPL-2.0-or-later license.

## 3. Public interface

Domain scoping (#4011 S4): supervisor tasks are the FRAME bind-all
phase (enumeration, attach/detach, authorization — registration
objects escape to every family; class probe callbacks and module
shims nest their own domain). Runtime phases nest their family:
input/serial pumps, bound-port resume, LED sync and Bluetooth wake
in DRIVER_3, NIC wake in DRIVER_0; enumeration polls run FRAME with
the interleaved input pumps in DRIVER_3 (`enumeration_wait::run`).
Host-controller transport DMA (xHCI rings/contexts/scratchpads and
the legacy EHCI/OHCI/UHCI descriptor arena and transfer buffers)
labels `DomainId::HOST` (4) and the host ISRs declare HOST: those
buffers carry every client family's payload, so no client domain
owns them; client payload staging keeps the client's label (ASIX
net staging DRIVER_0). USB host is built-in only; client modules
declare their own family (`net`/`block`/`input`).
What the phases have in common is shared memory: endpoint tables, class
bindings, transports, and what a pump adds to them (it opens a
shared-allocation window). A usbfs file's requests and claims are
DRIVER_3's: the task that runs them is spawned there, and the last user
of the file drops them there.

DWC3 gadget (#1061/#5682): `snps,dwc3` and the Samsung
`synopsys,dwc3` core spelling bind from Devicetree; host mode
fronts xHCI, peripheral mode runs the UDC. Under a
`samsung,exynos9-dwusb` wrapper (GS201/Pixel 7 shape) the glue
is gadget-only under the #5680 restricted-pool exception:
buffers only from the DT `memory-region` `shared-dma-pool`
(`DmaDevice::restricted_pool`, sunset named in code and boot
log), host mode and any tree describing `iommus` refused
fail-closed, PHY/power-domain recorded and left as the
bootloader left them (#5679), composite CDC-ACM + CDC-NCM
(`gadget_cdc_ncm`, NTB-16 only) composed, and a `usb_role`
switch provider consuming Type-C data-role decisions
(device starts, none stops, host refused; no charger/VBUS
control surface). Silicon validation pending (phone not
unlocked); fixture/model tests carry the GS201 tree shape.

Each xHCI host owns its PCI requester's `DmaDevice`. All command/event and
transfer rings, contexts, scratchpads, endpoint streams and transfer staging
allocate under that domain and coherent mask. No controller uses another
host's IOVAs. PCI probe attaches the requester before enabling mastering.

- Legacy host controllers (EHCI prog-if `0x20`, OHCI `0x10`,
  UHCI `0x00` under PCI class `0c03`) are live drivers
  (`legacy` module, #749), not structural stubs: probe claims
  ownership (EHCI EECP/USBLEGSUP hand-off, OHCI ownership
  request, UHCI legacy-support release), programs async +
  periodic schedules (EHCI async ring / periodic frame list
  with iTD/siTD and split transactions behind a high-speed hub
  TT; OHCI control/bulk ED lists + HCCA interrupt table; UHCI
  frame list with isochronous TD chain, interrupt and async
  skeleton QHs), runs the controller, and a per-controller
  supervisor enumerates root and hub downstream ports
  (debounce, reset, address assignment, descriptors,
  `SET_CONFIGURATION`, endpoint configuration), offers the
  device to the class-driver registry, and binds its HID
  interfaces through usbhid (`hid::raw::bind_unclaimed`) and
  pumps them. EHCI root ports that train
  full/low-speed are released to a companion OHCI/UHCI via
  `PORTSC.PortOwner`, which has the port until the hardware takes
  it back when the device goes (`companion_owns`); with no
  companion they are logged and left (EHCI has no TT of its own). UHCI is x86_64-only (I/O
  BAR); other architectures decline its probe.
  `USBDevice` is the unified class-driver handle across xHCI
  and legacy controllers: `controller_id()` is in one space
  (xHCI ids below `xhci::MAX_CONTROLLERS`, legacy ids above
  it), `controller()` returns the xHCI handle only for xHCI
  devices, and control/bulk/interrupt/isochronous transfers,
  endpoint configure/drop, halt recovery and descriptor reads
  route by backend. Legacy slot ids are USB addresses, one
  transfer may be outstanding per endpoint (isochronous
  pipeline depth 1, unlike xHCI), and stale handles fail
  closed by generation after disconnect.
  A descriptor holds at most 16 KiB on EHCI, 4 KiB on OHCI and one
  packet on UHCI, in whole packets. A short packet ends a bulk or
  interrupt read, and takes a control read to its status stage, on all
  three kinds (Linux `qtd_fill`, `td_submit_urb`, `ed_halted`,
  `uhci_fixup_short_transfer`). A split control or bulk transfer that
  fails without a stall or is cancelled is followed by
  `CLEAR_TT_BUFFER` to the hub.
  An unlinked queue head, its descriptors and its transfer buffers
  stay allocated until a running controller has let go of them:
  three frame boundaries on all three kinds, on EHCI also an
  async-advance cycle, an overlay at rest and a second cycle (Linux
  `end_unlink_async`; a cycle counts as ended after 10 ms,
  `ehci_iaa_watchdog`), on OHCI also `HcControlCurrentED` and
  `HcBulkCurrentED` elsewhere. Queue heads are released in the order
  they were unlinked in. An endpoint with a cancelled transfer refuses
  a new one until then, and goes on with the data toggle that the
  controller left.
  Each legacy controller is a bus of its own, numbered after the
  xHCI buses that are there at boot (`usbdev::root_hubs`; a bus keeps
  its number for good, `usb_register_bus`), with a root hub in sysfs that
  names its driver (`usb_sysfs::Hcd`). Its devices are registered
  with `usbdev`, so sysfs, usbfs and the authorization attributes
  cover them as they do xHCI devices; `legacy::run_authorization`
  carries the writes out. Control transfers on one device wait for each
  other (`submit_control`). A controller that stopped or is gone loses its
  devices (`usb_hc_died`), and so does a port that is no longer enabled.

- Multiple xHCI controllers: every controller that probes is brought up and
  retained as `xhci<N>` (`Xhci::id() == N`, probe order, at most
  `xhci::MAX_CONTROLLERS`); a controller whose bring-up fails logs its error
  and does not prevent the others. `xhci::controllers()` lists them,
  `xhci::controller_by_id(id)` resolves one, and `xhci::first_controller()`
  exists only for callers with no device context (diagnostics, fixtures).
  Slot ids and root-port numbers are unique only within a controller, so
  every binding carries its controller: slot/port-keyed registries are
  `xhci::PerController` (one registry per controller: hubs, boot/report
  keyboards, mice, touchpads, RMI/Elan touchpads, consumer, generic HID, ACM, vendor serial,
  xpad), and index-keyed records (MSC, fingerprint, CDC-NCM/ECM, r8152, UVC,
  UAC, CCID, CTAP, btusb) store a `controller` field. Per-slot detach and
  recovery teardown take the controller (`attach::detach_all_bindings(id)`,
  `class_registry::UsbUnbindFn = fn(controller, slot)`), and device paths
  (devfs, block, net, sound, video) reach their own controller via
  `controller_by_id`. One supervisor task runs per controller; a controller
  bound after the supervisors start gets its own. The interrupt handler
  services every controller. Each controller has its own system sleep (see
  below), and class resume replays run per controller.
- The VIA VL805 (`1106:3483`, Pi 4 USB behind the BCM2711 PCIe
  host) binds by explicit ID ahead of the `0c0330` class backstop.
  Before bring-up the probe runs `narf_bus::vl805::init_vl805`
  (Linux `quirk_rpi4_vl805`): a zero firmware-version dword after
  PERST# triggers the VideoCore `NOTIFY_XHCI_RESET` firmware
  reload through the mailbox-registered notifier; every other
  outcome proceeds. Transfer rings are 64 TRBs in 4 KiB
  allocations, const-asserted overfetch-safe against the VL805's
  four-TRB prefetch, so Linux's `XHCI_TRB_OVERFETCH` dummy page
  is not needed. Its USB 3 links go into U1 and U2 (`XHCI_LPM_SUPPORT`).
- Each supervisor waits between cycles in `supervisor_wait::park`, which
  ends on a kick of its controller: `Xhci::kick_supervisor()` (an API
  caller with work for the supervisor's pumps), and internally every Port
  Status Change Event, queued Transfer Event (a HID report, a hub
  status-change completion) and controller error.
  `Xhci::supervisor_kicks()` counts kicks and
  `Xhci::port_status_events()` that controller's Port Status Change
  Events. As Linux's `hub_wq`, the supervisor arms a timer only for a
  deadline of its own (`supervisor_wait::next_deadline`, an hrtimer at
  exactly that time): the earliest idle-suspend window ending
  (`attach::next_idle_suspend_ns`; a vetoed or refused suspend restamps
  the port, so it waits a new window), a re-sample every 8 ms on a
  controller without MSI-X/MSI/INTx or every 250 ms while a hub has no
  status-change endpoint, a 100 ms retry of a controller reset that
  could not run, and a look at the ports every 2 s where they can hang
  without an event (`Xhci::compliance_check_at`, see system sleep). With none of these it parks with no timer. A kick that
  is only pump work (input, serial TX) runs the pumps and parks again; a
  Port Status Change Event of its controller, a hub status-change report,
  a deadline or a controller error runs a full cycle. A cycle does not
  park while a root port or a hub port still has an attempt to make.
  System resume kicks every supervisor (Linux `hub_activate(HUB_RESUME)`).
- System sleep, suspend-to-idle and S3 (Linux `usb_suspend`,
  `xhci_bus_suspend`, `xhci_suspend` and their resumes):
  - The `usb-bus` system-PM hook (`system_sleep`) registers in the PostCore
    stage, before the hook of any driver of a USB device, also one in another
    crate. So it prepares after them and resumes before them. For each xHCI
    controller it stops new work first and waits up to
    10 s for the work in progress; a controller that stays busy refuses the
    suspend. The supervisor's cycles are such work (Linux freezes
    `hub_wq`), and so are control transfers, endpoint configuration and
    endpoint stops of the class drivers, the packets of a USB audio stream,
    and every disk command from its first transfer to its status
    (`usb_stor_suspend`, `uas_suspend`). Work that starts later waits for
    the resume without a timer. The block layer keeps new disk requests back
    (`UsbMscBlockDevice::held_back`). A disk command from the task that runs
    the suspend, or the power-down of a hibernation, fails at once instead
    (`device_pm::in_transition`), and one from another caller that cannot
    leave its CPU does after 2 s.
  - A disk whose mode pages say that it has a write cache in use writes it to
    the medium first (`sd_suspend`, `sd_read_cache_type`). It has 60 s for it,
    while other tasks run, and may fail three times (`sd_sync_cache`). After
    that the suspend is refused, so that no data is left in the cache of a disk
    that may lose its power.
  - A device wakes the system if its `power/wakeup` says so
    (`narf_bus::wakeup::WakeupDevice::Usb`). The file exists for a device
    whose configuration offers remote wakeup, and is `enabled` at first for a
    boot keyboard only (`usbhid_start`). Such a device gets
    DEVICE_REMOTE_WAKEUP, or FUNCTION_SUSPEND at SuperSpeed
    (`control::remote_wakeup`), and the USB 2 hub ports between it and the
    root port are suspended, the nearest to the device first. What woke is
    counted in its wakeup source.
  - Every link behind a SuperSpeed hub goes to U3 by itself, those behind a hub
    before its own (`UsbHub::enter_u3`, `usb_port_suspend`), and back to U0
    after the sleep. A SuperSpeed hub that may wake the system does so for the
    events of its ports (PORT_REMOTE_WAKE_MASK, `hub_suspend`).
  - Devices that runtime PM had suspended resume first, so that their
    `power/wakeup` counts and not what their driver armed (`choose_wakeup`).
    The driver that parked one takes it up again after the sleep
    (`attach::parked_port_woke`).
  - The bus suspend stops every running endpoint (Stop Endpoint with the
    suspend bit) and sends every enabled root port in U0 to U3. Queued
    transfers stay queued: their Stopped events are dropped, new transfers
    are queued without a doorbell, and the resume rings every endpoint. An
    over-current port refuses the suspend. Each root hub has a
    `power/wakeup`, `disabled` at first as in Linux. Once it is `enabled`, its
    ports wake the system for a connect or a disconnect and for an
    over-current, and a change that is there already refuses the suspend
    (`usb_power::root_hub_may_wake`).
  - The controller itself sleeps in the device phase, one `xhci<N>` entry
    each, a PCI one behind `narf_power::pci_pm` (D3, PME; wake is enabled by
    default as in `usb_hcd_pci_probe`). It refuses when its bus is not
    suspended, so a sleep without the asynchronous phase is refused too. It
    halts, empties the command ring, keeps its registers and saves its state
    (CSS). A port that a device wakes at that moment refuses the suspend.
    The interrupt handler leaves a sleeping controller alone.
  - The resume restores the registers and the state (CRS) and runs the
    controller; the hook then brings the ports to U0. After a save or
    restore error, a timeout, or on a model that Linux resets on resume, the
    hook runs `recover_controller` and powers the ports, and every device has
    lost its state. The reset empties the event ring: the controller starts
    over with cycle 1, and an entry of an earlier lap would pass for a new
    event.
  - What single controller models need is in `xhci/quirks.rs`
    (`xhci_pci_quirks`, `Quirks::of` for the PCI IDs and `Quirks::probe` for
    the machine):
    - Intel's stuck PME (`XHCI_PME_STUCK_QUIRK`): the internal PME flag is
      cleared before and after D3. The firmware is told once, before the first
      D3, that the controller uses it (`_DSM`, `xhci_pme_acpi_rtd3_enable`).
    - Cherry View's SSIC ports count as unused in D3
      (`XHCI_SSIC_PORT_UNUSED`), and AMD Raven 2 clears its sparse control bit
      (`XHCI_DISABLE_SPARSE`).
    - No D3cold for AMD Renoir in suspend-to-idle (`XHCI_BROKEN_D3COLD_S2I`,
      S3 may use it), nor for a controller with the compliance checks below.
    - Beside an Intel EHCI controller, bring-up and every resume give the
      shared ports to the xHCI controller, as on Panther Point
      (`usb_enable_intel_xhci_ports`).
    - ASMedia's flow control is set after each reset and each resume
      (`XHCI_ASMEDIA_MODIFY_FLOWCONTROL`).
    - Renesas controllers behind an IOMMU get addresses above 4 GiB cleared
      before a reset (`XHCI_ZERO_64B_REGS`).
    - A power-off for hibernation turns ports in U3 off on Tiger Lake and
      Alder Lake PCHs, whose firmware boots slowly otherwise
      (`XHCI_RESET_TO_DEFAULT`). The port of a device that may wake the system
      stays in U3.
  - A USB 3 root port can hang before it shows its device, and only a warm
    reset frees it (`xhci/stuck_ports.rs`). A supervisor cycle resets a port
    with Cold Attach Status, once until its state changes. The bus resume
    resets one in polling or compliance mode on the Intel controllers that do
    not set that status (`XHCI_MISSING_CAS`). HP's Z420, Z620, Z820 and Z1
    have a redriver behind which a port can enter compliance mode without an
    event (`XHCI_COMP_MODE_QUIRK`): their supervisor looks at the ports every
    2 s and resets such a port, until each port was in U0 once. A sleep or a
    controller reset starts that again.
  - A port of a SuperSpeed hub hangs in SS.Inactive or in compliance mode
    (`UsbHub::needs_warm_reset`, `hub_port_warm_reset_required`). Its reset is
    a warm one then, also the next one if a hot reset left it so
    (`hub_port_reset`). The walk over the ports of a hub frees a hanging port
    without a device by itself, and has the device of any other one enumerated
    again (`port_event`).
  - USB persist (`reset_resume`, Linux `usb_reset_and_verify_device`): a device
    whose port is off after the sleep, or whose controller or hub was reset,
    goes on as the same device if its `power/persist` allows it. So does one
    with `USB_QUIRK_RESET_RESUME` after every sleep. The hook gives it up to
    2 s to connect, then resets it, addresses it in up to four tries and
    compares its device, BOS and configuration descriptors and its serial
    number with those from before (`usbdev::unchanged`,
    `descriptors_changed`). Without a serial number two devices of a kind look
    the same, as in Linux. Then its configuration is set again. A device that
    fails any of this is disconnected, with all devices behind it. The speed
    has to be the one from before, but a SuperSpeed device may come back faster
    (`may_change_speed`, `hub_port_init`).
  - The device keeps its slot number and its generation
    (`Xhci::take_slot`, `Xhci::readdress_device`), so its records, its number,
    its sysfs entries and open usbfs files stay. Receipts of earlier transfers
    stay stale (`bulk_owner::renew_serials`).
  - Hubs, disks (Bulk-Only and UAS) and devices without a driver go on in
    this way. A disk keeps its block device. Its requests wait until the pipes
    are set up again, its unit attentions are cleared, and it has up to 30 s
    to spin up (`msc::reset_resume`). If a logical unit says that its removable
    medium was changed, its block devices go, and the unit gets new ones for the
    new medium after the resume (`change_medium`). The other units of the
    device go on. Interfaces that a program uses through usbfs are unbound, and
    the supervisor probes them again (`unbind_marked_interfaces`,
    `rebind_marked_interfaces`). `reset_resume::DRIVERS` lists the other class
    drivers that go on: those that have a `reset_resume` in Linux. A device
    with any other driver is disconnected, and the supervisor enumerates it
    again.
  - HID (`hid::raw::reset_resume`, `hid_reset_resume`): an interface goes on if
    it still has the same report descriptor. It gets SET_IDLE and its
    endpoints, a report that was on its way out is given up, and its input
    driver sets the LEDs, the touch mode and the wheel resolution again
    (`HidDriver::reset_resume`). An interface that cannot go on is bound again
    alone. Precision touchpads, RMI4 and Elan pads and Wacom tablets do the
    same and get their modes back.
  - Serial: a CDC-ACM device hangs up the tty that somebody has open, as
    `acm_reset_resume` does: the file reads its end, and the same
    `/dev/ttyACM<N>` can be opened again with its settings
    (`cdc_acm_bridge::hang_up`). Of the vendor adapters only the CH341 goes on.
    The system resume of both sends the line settings again.
  - The hook does this parents first, before it lets go of the controller and
    before the class drivers resume, so it waits for none of them. While a
    driver still binds, or if the controller failed, it leaves every device to
    the supervisor, which enumerates again what lost its state.
  - The supervisor looks at every port after the sleep. A device whose port is
    off then is detached and found again (`Xhci::root_port_enabled`,
    `PortWalk::dropped`). A USB 3 port turns itself on for a new device, so
    every other device has to answer with the device descriptor it had
    (`usbdev::still_there`, `finish_port_resume`). After a new connection on a
    port that is on, in a sleep or not, its other descriptors and its serial
    number count too (`PortWalk::reconnected`, `descriptors_changed`).
  - USB audio: the `snd-usb-audio` hook stops the open streams before the bus
    goes down, and they do not refuse the sleep. Their users get `ESTRPIPE`
    until they resume or prepare them, which selects the interface and the
    rate again (`StreamState::need_setup`). The mixer gets its values back at
    the resume (`usb_audio_suspend`, `usb_audio_resume`).
  - Hibernation: the hook only holds the controllers and waits for the work in
    progress, since memory for the image may still go to a USB disk. Disks go
    on (`Sleep::disks_run`). The callbacks of the device phase take the bus
    down with its controller, as above. For the snapshot nothing is armed
    (`hcd_pci_freeze`). The thaw wakes the bus, and the image may go to a USB
    disk. For the power-off the devices and root hubs that may wake the
    machine are armed (`hcd_pci_suspend` as `.poweroff`), and the `power/wakeup`
    of the controller decides about it. The resumed image resets every
    controller, and USB persist sets the devices up again as after a sleep
    (`hcd_pci_restore`). A power-off that failed wakes the bus instead, because
    the image that is then dropped may be on a USB disk. In a boot that
    restores an image nobody holds the controllers: they halt before the jump,
    and run again if there is none.
  - A module's driver goes on after a reset if it registered with
    `DRIVER_RESET_RESUME`, no request of it runs and it selected no alternate
    setting (`module_datapath::reset_resumes`). Its endpoints are configured
    again, and its next RESUME callback says that the device was reset
    (`narf_bus::module_usb::take_reset`). `usb-storage.ko` is such a driver.
    The kernel holds the requests to its disk back over a sleep
    (`modules/src/module_pm.rs`), and it writes the cache of the stick to the
    medium before. It sends the flush without asking for the mode pages, since
    it cannot clear a stall that the question may cause. If the medium was
    changed, the driver is bound anew (`module_usb::rebind`).
  - Cameras and sound cards: a camera gets SET_INTERFACE(0) and the controls
    that somebody changed (`devfs_bridge::restore_controls`), it is listened to
    again (`uvc_status::listen`), and its stream starts again as after any sleep
    (`uvc::reset_resume_with`). A sound card gets its clock selector back. The
    rate and the mixer follow as after any sleep (`uac::reset_resume`).
  - Network adapters (`usbnet`): the tasks of a driver use its device in turns
    (`Adapter::turn`). The sleep takes their transfers back, waits up to 2 s
    until no turn is left, and refuses frames from then on. Then the driver
    puts its chip to sleep (`Chip::suspend`), and at the resume it starts it
    (`Chip::resume`), with the link down until the chip reports it. After a
    reset the bus sets the endpoints again first (`Chip::restart`). CDC-NCM
    goes on only if the device takes the frame format from before. RNDIS has no
    `reset_resume`, as in Linux, so such a device is bound anew. `asix` does
    the same with tasks of its own.
  - Wake-on-LAN (`ethtool -s <if> wol`): the r8152 and the LAN95xx turn the
    `power/wakeup` of their device on and off with it, as their Linux drivers
    do, and the r8152 also at the bind. With `ax88179` and `asix` it only sets
    what the chip looks for, and `power/wakeup` is the user's. An r8152 sleeps
    out of band (`rtl8152_down` and its variants). A LAN95xx sets its frame
    filters and goes into SUSPEND0, into SUSPEND1 if it waits for a cable, or
    into SUSPEND2 if nothing is to wake it.
  - The port of a device with `USB_QUIRK_DISCONNECT_SUSPEND` goes off once
    everything is suspended (`cut_off`), and the device gets a reset at the
    resume.
  - EHCI, OHCI and UHCI controllers (`legacy_sleep.rs`): the same hook holds
    each of them, which ends the round of its supervisor (up to 10 s), sets
    remote wakeup, suspends the hub ports above and cuts off as on xHCI. No
    disk driver works behind them, so there is nothing to flush. Then the bus
    stops: EHCI suspends each of its ports and halts (`ehci_bus_suspend`),
    OHCI stops its lists and goes to UsbSuspend (`ohci_rh_suspend`), UHCI goes
    into Global Suspend if the root hub may wake the system and otherwise only
    halts (`suspend_rh`). Queued transfers stay in the schedules and go on
    after the sleep. A wakeup that is pending refuses the suspend.
  - Their PM callbacks turn the interrupts off, and the PCI layer uses D3.
    `Regs::asleep` keeps everybody off the registers there. The root hub has
    `power/wakeup`, off by default. The faults of single models that Linux
    knows are in `wakes_from_bus`, `suspends_ports_first`, `uhci_wakes` and
    `keeps_wake_signal`.
  - At the resume a controller kept its state if EHCI still has `CONFIGFLAG`,
    OHCI is in UsbSuspend or UsbResume without a list, and UHCI is stopped in
    Global Suspend (`uhci_kept`; as in Linux, one that slept without it never
    counts). The hook then signals the resume. Any other controller starts
    anew with all ports off (`restart`). EHCI comes after its companions, since
    it takes all ports when it starts. It gives a companion's ports back by a
    reset (`ehci_hand_over`).
  - USB persist (`legacy_persist.rs`): once all buses are up, the hook has the
    supervisor of each controller look at its devices, between two rounds and
    while the controller is still held (`Round::Persist`, at most 30 s). What
    happens to a device is decided as on xHCI (`reset_resume::decide`). One
    that is reset gets its old address again, so that it keeps its entry in the
    device table. All of its descriptors and its serial number have to be the
    same. Then its configuration and endpoints are set, a hub powers its ports,
    and the drivers go on: hubs, HID, the network adapters and modules that say
    so. The port of any other device that lost its state goes off, and the
    supervisor detaches the device and enumerates what is there.
  - Hibernation goes as on xHCI (`take_down`, `bring_up`), and the restored
    image starts all of them anew. In the boot that restores it, EHCI and OHCI
    only stop their lists, and UHCI goes into Global Suspend. A controller that
    loses its state between the snapshot and the power-off starts at once, but
    its devices are set up again only at the end, by the supervisor.
- Which CPU: supervisors, class pumps without completions of their own and
  module requests run on any CPU. The slot table lock is waited for when
  another CPU holds it; `NotReady` from it means a controller reset only.
  Tasks that take completions off a controller for a class (the receive,
  status and notification pumps of the USB network drivers and the module
  datapath's pump) go through `giveback::spawn_giveback`: they run on the
  CPU that the controller's interrupt is delivered to and follow it, as
  Linux gives URBs back from `system_bh_wq` on that CPU. A controller that
  is polled keeps them on the boot CPU, so frames stay in order.
- Runtime suspend dispatch is
  `class_registry::dispatch_suspend(controller, hub_slot, port)`;
  `UsbSuspendFn` receives the same three coordinates. r8152, CDC-NCM,
  CDC-ECM, btusb and UVC match the controller before selecting a record or
  vetoing a port suspend. Resume and `suspended_hub_ports(controller)` wake
  snapshots use the same identity, including when two controllers assign
  the same slot and downstream port. Detaching one controller's device
  preserves the other device's interface and devfs/sysfs publication.
  Class drivers and suspend hooks each have a 32-entry registration budget;
  repeated registration under the same name does not consume another entry.
- UVC registry indices are append-only. Detach marks matching entries retired,
  stops their streams, releases descriptor/control tables and withdraws video
  nodes. Indexed operations reject retired entries. Removing a camera never
  shifts another camera's capture-pump or pending-control index; a replug
  receives a new index and video node.
- Before an installed `narf.disks=root-ro|root-rw` root is mounted, USB late
  initialization primes the normal supervisors (one per controller; the
  root may sit behind any of them) if the unique `root=UUID=` is
  valid but not registered. This wait is bounded to 30 seconds and uses the
  synchronous spin bridge outside the executor, without holding a lock.
  The same pinned supervisor futures are then spawned, preserving claimed
  ports, pending transfers and hub state; enumeration is not restarted.
  An already registered root incurs no wait. A missing or ambiguous root
  still fails through the normal root selector and disk-policy checks.

- `UsbHub::attach(xhci, slot_id, iface_num, device_protocol, speed, config)`
  binds an addressed, configured hub. A high-speed protocol-2 hub must expose
  a multiple-TT alternate for that interface; if it refuses `SET_INTERFACE`
  the hub continues single-TT in alternate 0 (Linux `hub_configure`).
  USB 2 hubs return class descriptor `0x29`. At SuperSpeed and SuperSpeedPlus
  the driver requests the 12-byte `0x2a` descriptor and sends `SET_HUB_DEPTH`
  before port power. The xHCI route supplies the depth, zero for an external
  hub connected directly to a root port. A failed depth request aborts attach.
  A hub at level 6 (Linux `MAX_TOPO_LEVEL`, five hubs above it) is refused at
  every speed and on every host controller, before it is asked anything
  (`HubError::TooDeep`); it stays configured without a driver.
  `port_speed` uses USB 2 low/high flags only on USB 2 hubs. Children of
  SuperSpeed hubs use SuperSpeed. On SuperSpeedPlus hubs the driver reads
  extended port status and matches its RX speed ID and lane count against the
  hub's BOS sublink attributes, following Linux `get_port_ssp_rate`. A missing
  BOS or unknown sublink speed leaves the child at SuperSpeed.
  `interface_alt` and `interface_protocol` retain the selected mode;
  `is_multi_tt()` describes that active mode, rather than the Device
  Descriptor capability. `Xhci::mark_as_hub(slot, ports, multi_tt, ttt)`
  programs Hub, MTT, Number of Ports and (high-speed hubs) TT Think Time with
  Configure Endpoint on a copy of the slot context; its failure prevents
  publication of the hub and downstream children. After it,
  `UsbHub::activate(xhci)` adds the hub's status-change interrupt-IN
  endpoint (the interface's first endpoint, `hub::status_endpoint`; transfer
  `min(wMaxPacketSize, 8)` bytes, `UsbHub::status`) and submits it (Linux
  `hub_activate`); failure leaves `status` empty and the hub on the walk
  alone. In its inter-cycle wait the supervisor consumes completed
  status-change transfers (`attach::hub_status_changed`, which resubmits
  them and clears C_HUB_LOCAL_POWER / C_HUB_OVER_CURRENT for a hub-level
  change) and starts the next cycle at once when one reported a change
  (`hub_irq` → `kick_hub_wq`). `connected_downstream_ports(xhci,
  suspended)` acknowledges each port's C_PORT_CONNECTION, C_PORT_ENABLE,
  C_PORT_OVER_CURRENT, C_PORT_RESET and (USB 3.x hubs) C_BH_PORT_RESET,
  C_PORT_LINK_STATE and C_PORT_CONFIG_ERROR, and C_PORT_SUSPEND on a port
  not in `suspended` (the hub's `suspended_downstream`): there it only
  marks a host resume completing (Linux `port_event`). A suspended port's
  C_PORT_SUSPEND is a remote wakeup and stays with the wake watches. A
  connected port with a C_PORT_CONNECTION or C_PORT_ENABLE change that is not
  enabled is reported as `PortWalk::dropped`, and the supervisor detaches the
  device bound there and attaches the port anew. One that is enabled after a
  C_PORT_CONNECTION is reported as `PortWalk::reconnected`, and its device is
  looked at first (`usbdev::still_there`). `HubBinding::walk_pending` marks a hub whose ports must be walked
  (set at bind, by a status-change report, and kept while a port attempt
  failed with retry budget left; `attach::set_walk_pending`);
  `attach::hubs_to_walk` selects the hubs a cycle walks: those with a walk
  pending, and hubs without a status-change endpoint (Linux `hub_event`
  for a hub whose `event_bits` are set). The NIC and Bluetooth remote-wakeup watches run in a cycle
  that walked a hub. The
  supervisor tries one root port per cycle but does not park while another
  connected, unclaimed port with retry budget remains
  (`enumeration_wait::root_ports_to_attempt`). Hub port power-on waits
  `bPwrOn2PwrGood` (at least 100 ms); a hub port reset waits 10 ms before the
  first status read, allows 800 ms and then 50 ms of reset recovery.
- `hid::BootKeyboard::attach(..., identity: InputId)` publishes an evdev
  keyboard only after protocol selection and interrupt-IN arming succeed.
  Its live report pump uses the shared evdev-aware keyboard decoder, sending
  key/modifier transitions to both the console ring and `/dev/input/eventN`.
  Unplug, controller recovery and binding destruction release held keys and
  remove the evdev node. The USB identity comes from the Device Descriptor.
  The node declares the three lock LEDs. A change of them wakes the supervisor,
  which sends the boot output report (`hid::sync_leds`, SET_REPORT); on the older
  controllers the report loop does.
- HID boot-interface selectors return an endpoint together with its owning
  alternate-zero interface. Declared boot interfaces take precedence over
  subclass-zero compatibility matches; a declared boot mouse prevents its
  auxiliary non-boot keyboard interface from claiming the whole device.
- `HubDescriptor::tt_think_time()` returns the USB 2.0
  `wHubCharacteristics[6:5]` encoding programmed into the high-speed hub's
  own xHCI Slot Context. A low/full-speed child's `Topology` carries the TT
  hub slot and port plus `mtt` (set when the hub runs multiple TTs).
- Runtime suspend follows `autosuspend_check` (`usb_power::autosuspend_check`).
  A device stays awake as long as a driver without autosuspend has it, a
  program has its usbfs node open (unless it used ALLOW_SUSPEND), or a driver
  needs a remote wakeup that the device does not offer. `usb_power::DriverPm`
  says for each driver whether it supports autosuspend: that takes a driver
  that resumes the port before it uses the device. A module says so when it
  registers (`DRIVER_SUPPORTS_AUTOSUSPEND`), counts its uses with
  `narf_usb_autopm_get` and `_put`, and the kernel counts the requests to its
  disks. A sound card is in use while a stream is open and while a control is
  written (`uac_card::Awake`, `snd_usb_autoresume`). A control that is read
  comes from what was written if the card sleeps. After a sleep the mixer gets
  its values back, and the next stream selects the interface and the rate again.
- `autosuspend` puts one device to sleep and wakes it (`usb_port_suspend`,
  `usb_port_resume`), on a root port or on a hub's: `autosuspend::suspend` sets
  the remote wakeup if a driver needs it and suspends the port, by the link state
  U3 on a SuperSpeed hub. `autosuspend::wake` first wakes the hubs above the
  device, from the root hub down, and clears the remote wakeup. A `Turn` on the
  port keeps the two apart, also against a driver that starts to use the device.
- A hub sleeps as soon as all devices behind it do, without a delay
  (`hub_probe`), on a root port as well. It has to have remote wakeup and a
  status-change endpoint, the supervisor has to have looked at its ports, and
  the hubs of `hub_id_table` that have trouble with it stay awake
  (`autosuspend::hub_is_idle`). Before it sleeps, its status-change endpoint
  stops with the transfer still queued (`Xhci::pause_endpoint`), and a
  SuperSpeed hub is told to wake the host for every change of a port. When it
  wakes, the endpoint goes on and the supervisor looks at its ports
  (`hub_activate`). A SuperSpeed hub then stays awake for 200 ms, in which the
  links behind it train. A hub that does not wake is disconnected.
- A device that signals a wakeup is resumed by the supervisor, whatever its
  driver (`usb_remote_wakeup`): on a root port after a Port Status Change Event
  (`autosuspend::wake_from_root_ports`), behind a hub after the walk over its
  ports (`autosuspend::wake_from_hub_ports`).
- A device with `USB_QUIRK_RESET_RESUME` may suspend if every driver of it can
  go on after a reset and none needs a wakeup. `attach::resume_port` resets it
  once its port is awake (`reset_resume::after_port_resume`), before the driver
  that asked goes on. Other tasks wait meanwhile. A device that does not come
  back is disconnected, and the supervisor looks at its port again.
- Hub downstream idle-suspend: the supervisor marks ports bound via
  `attach::mark_ports_bound`, which also stamps each port's
  last-activity tick (a port's idle window runs from bind). Class
  drivers feed `attach::mark_port_activity` on each completed
  transfer and call `attach::resume_port` before a transfer to a
  port that may be suspended. `msc::try_bind_msc_already_addressed`
  takes the device's hub context — (parent hub slot id,
  downstream port), `None` on a root port — and `MscDevice` records
  it as `hub_port`; its BOT funnels resume-then-feed on every
  transaction. The slot id, not a `HUBS` index, is the context key:
  hub detach removes a `HUBS` entry with `retain`, shifting every
  later index, so a cached index silently retargets after a detach
  (#892); every use resolves the hub by slot id under one lock
  hold. The pumped HID classes (boot keyboard, boot mouse,
  PTP touchpad, RMI/Elan touchpad, consumer control, generic HID) record the same `hub_port`
  context through their `try_bind_*_already_addressed` binders;
  their pumps feed on each completed interrupt-IN report, and the
  supervisor resumes suspended HID-bound ports immediately before
  the pumps each cycle (`hid::resume_suspended_hub_ports`),
  opening a fresh idle window — a suspended port gates the very
  interrupt endpoint the pump polls, so the resume has to come
  from the supervisor side of the pump, not from report traffic.
  No pump holds its per-controller registry lock (IRQ-safe) across a
  binding: the boot keyboard and boot mouse pumps move the bindings out
  for the pass (`hid::pump_unlocked`), the others snapshot them, so the
  event-ring drain, input routing and the pumps' console notes run with
  interrupts enabled.
- USB-HID RMI4 / Elan touchpads (issue #1681): after the PTP branch
  in the attach cascade, `hid::rmi_elan` classifies by VID/PID
  against the existing `RMI_DEVICE_TABLE` / `ELAN_DEVICE_TABLE`
  (Elan I2C-HID rows never match on USB), or — for a Synaptics VID
  with no table row — by the Linux `HID_GROUP_RMI` group route
  (issue #1718): a Generic Desktop Pointer collection plus a
  vendor-page (≥ 0xFF00) collection in the report descriptor, with
  no Digitizer Contact ID input (which would assign MULTITOUCH /
  PTP instead). It binds the HID interface
  (Elan prefers interface 1, per Linux `hid-elan.c`), and probes
  through a synchronous `HidIo` / `ElanHidIo` backend over xHCI
  (interrupt-OUT output reports, control SET_REPORT Feature
  reports, control GET_REPORT Feature reads, bounded interrupt-IN
  wait). The sync backend bridges to the async xHCI control path
  with `block_on_spin` (the `btusb` precedent — the halting
  `block_on` would panic inside the supervisor's executor poll).
  That backend serves the bind, the reset and system sleep. The
  report pump never waits for the device: a report that needs
  registers read back goes to the binding's worker (`hid::rmi_work`,
  Linux `attn_fifo`: 16 reports, 1 s for each read attempt), which
  uses awaited transfers and holds no spin lock while it waits. The
  reset and system sleep wait for its read to end (Linux
  `page_mutex`) before they take the pump away. What is queued when
  the pad goes to sleep is dropped (`rmi_disable_irq`).
  The pump (`hid::rmi_elan::PumpState::emit_contacts`) issues a
  fresh monotonic tracking id per new contact (Linux
  `input_mt_new_trkid`: `trkid++ & TRKID_MAX`, issue #2849) and
  reports `ABS_MT_TOOL_TYPE=MT_TOOL_FINGER` per active slot
  (Linux `input_mt_report_slot_state`); `rmi_caps` / `elan_caps`
  declare the `ABS_MT_TOOL_TYPE` axis (0..=`MT_TOOL_MAX`) and the
  `BTN_TOOL_FINGER`..`BTN_TOOL_QUINTTAP` finger-count keys
  (Linux `input_mt_init_slots` with `INPUT_MT_POINTER`).
  A failed vendor probe falls back to generic HID for the same
  interface (`hid::generic::try_bind_generic_already_armed`, which
  does not re-arm the already-armed interrupt-IN endpoint), so the
  device is never dropped by this branch. The generic HID pump is
  wired into the supervisor's pump cycle so fallback bindings
  actually deliver reports.
  Every return to ATTN mode (a mouse-mode report, or the pump's
  recovery ladder) also writes each RMI function's configuration
  again, as Linux `rmi_reset_attn_mode` does through the driver's
  reset handler: the control registers and the interrupt mask are
  lost with the mode.
- USB touchpad system sleep (issue #2806): `hid::touchpad` registers
  the `usb-hid-touchpad` async system-PM hook. Prepare, before the
  controllers halt, writes a Precision Touchpad's modes as Linux
  `mt_suspend` does (high latency, no reports, contacts lifted) and
  puts F$01 of an RMI4 pad into sensor sleep (`rmi_f01_suspend`,
  which saves NOSLEEP). Resume, once the controllers run, sends
  `SET_IDLE(0, 0)` and the normal modes (`mt_resume`), and for RMI4
  sets ATTN mode, configures every function and restores NOSLEEP
  (`rmi_post_resume`). A pad that has to be enumerated again gets its
  modes at the bind. A refused report is logged and stops nothing. Both
  pumps skip a pad from before its first suspend report until after its last
  resume one (`hid::pump_gate::PumpGate`): a register read of an RMI4 pad
  waits for its answer on the endpoint that the pump polls.
- RMI4 reset (Linux `rmi_reset_work`): a mouse-mode report, a button report
  with motion in it, or a pump that failed too often asks for it, at most
  every 500 ms for the reports (`MouseRecoveryGate`), and a work item puts the
  pad back in ATTN mode and configures it with interrupts on and the pump
  away. Touch and button reports that come in during a register read are kept
  (`Rmi4Transport::take_aside`, 16 of them) and delivered after it.
- NIC idle-suspend (#1256): the USB NIC drivers (r8152, CDC-NCM,
  CDC-ECM) participate in hub idle-suspend through a class
  suspend-hook registry (`class_registry::register_suspend_hook`,
  `dispatch_suspend`) alongside the class-driver registry.
  Registry probes and the NCM/ECM walk arms receive the same
  hub context — (parent hub slot id, downstream port), `None`
  on a root port — and each NIC record stores it as `hub_port`
  plus a `suspended` park flag and a `wakeup_armed` flag. The
  supervisor's `idle_suspend_pass` calls `dispatch_suspend`
  with the controller ID for a candidate port BEFORE gating it (a gated port blocks
  all transfers, including the arming transfer); if any hook
  reports a failed park, gating is skipped that cycle and
  retried next cycle. Hooks are async (a sync hook bridging
  with `block_on` would panic inside the supervisor's executor
  poll) and self-filter by controller and hub context; they never hold their
  record lock across an await. Per-family park shapes: all
  three pumps park in place (yield without transfers, error
  counts, or link sampling; `pump_running` stays true, so
  resume needs no re-spawn) and detach dominates park. r8152
  additionally programs its chip wake filter with its
  Wake-on-LAN options via `apply_wol` — a failed filter program
  is `ParkFailed`, because gating without the wake filter
  would leave the device unable to wake on magic packet — and
  then issues SET_FEATURE(DEVICE_REMOTE_WAKEUP) (USB 2.0
  §9.4.2, feature selector 1, device recipient, `wIndex` 0);
  a stall on that transfer only clears `wakeup_armed` and the
  park still proceeds. NCM and ECM have no chip wake filter,
  so their hooks arm remote wakeup only. NIC pumps mark port
  activity only on delivered frames, never on empty polls, so
  an idle NIC still becomes a suspend candidate after the 30 s
  window; a TX-demand resume (send path resumes a parked port
  first, fails fast if resume fails, and opens a fresh idle
  window) wakes a parked device for traffic, following Linux
  usbnet runtime-PM semantics. The supervisor's wake-watch
  step (`wake_suspended_nic_ports`, after `resume_bound_ports`
  and before the pumps) resumes a parked NIC port only when a system
  sleep woke the port already, or on an
  observed remote-wakeup edge — the `C_PORT_SUSPEND` change
  bit (bit 2 of the high half, i.e. bit 18) of the hub port
  status word — because an unconditional resume would defeat
  autosuspend and WoL. r8152 link state restores via its
  status task once unparked; ECM link
  state re-reports via its notification pump. Root-port NICs
  never park (no hub to gate them). SuperSpeed/U3 is out of
  scope: the hub layer is USB-2.0-centric, so this covers the
  USB 2.0 port_suspend/port_resume path; an SS device whose
  SET_FEATURE(DEVICE_REMOTE_WAKEUP) stalls parks unarmed.
  Merge-order notes: the r8152 RX-checksum verdict (#1374) is
  driver-local pure logic, unaffected by suspend; the pending
  PLA_RMS MTU write (#1375) waits while the port sleeps.
- Fingerprint matching has a single authority (issue #918):
  `narf_drivers_fingerprint::FINGERPRINT_DEVICES` (31 entries: the
  scaffold table union the pre-#918 USB table). The USB binder owns
  no table of its own; `fingerprint::classify_vid_pid` maps the
  authority's `Family` to the transport vendor (`FpVendor`:
  Synaptics/Goodix/Validity → bulk-IN + bulk-OUT, ELAN →
  interrupt-IN), and `fingerprint::find_fp_endpoints` resolves
  endpoints from the configuration blob. A device whose blob lacks
  its vendor's endpoints fails with `EndpointsMissing` and falls
  through the attach cascade; it never binds with a bogus pair.
- `Xhci::address_device_with(..., Topology)` retains the topology for later
  Evaluate Context operations; marking a downstream device as a hub must not
  erase its route string or parent-TT fields.
- `xhci::Route` (`Topology::route_string`, `HubBinding`, `UsbDev`, `Placement`)
  is the xHCI route string in bits 0 to 19, where a hub port from 15 up reads 15
  (xHCI 4.5.2), and above it what each port number has past 15. Only the low
  part goes to the controller. Lookups, `devpath` and authorization use the
  whole, so two ports of a hub never share a route. `xhci::route_port` reads the
  port at one tier.
- `EndpointConfig` retains raw USB `wMaxPacketSize` and `bInterval` values.
  `Xhci::configure_endpoints` translates USB 2.0 periodic endpoints into xHCI
  Max Packet, Max Burst, Interval, CErr, and Max ESIT Payload fields using the
  addressed slot's negotiated speed.
- While a Configure Endpoint, Stop Endpoint or Reset Endpoint command of a slot is
  under way, only the endpoints that it names take no transfer (`NotReady`);
  the others go on (`drivers/usb/src/xhci/changing.rs`). So the stream of one
  function of a device loses nothing while another starts or stops.
- `Xhci::control_in` accepts only SETUP packets with the device-to-host
  direction bit set; `Xhci::control_out` accepts only host-to-device requests.
  Payload-bearing class requests (including HID `SET_REPORT`) must use the
  matching method so the xHCI Data Stage has the correct direction.
- Fingerprint readers publish one `/dev/fp<N>` node per bound reader
  through the devfs provider registry (`fingerprint::lookup_fp` /
  `enumerate_fp`, installed by the `usb-fp-devfs` initcall). The
  node index is the `FP_DEVICES` registry index: the first bound
  reader is `fp0`, the second `fp1`, and so on; lookup and
  enumeration agree by construction, so readdir never advertises a
  phantom node. There is no static `fp0` entry and no separate
  node global anymore (#920).
- The fingerprint bind, data-plane, and WBDI-recognition paths
  talk to the controller through one seam, `fingerprint::FpTransport`
  (issue #923): endpoint configuration, SET_CONFIGURATION, bulk
  transfers, interrupt-IN arm/poll, and EP0 control transfers.
  Production implements it as `XhciFpTransport` (resolving the
  controller by id per call); the attach cascade builds it for the
  controller it holds, and `/dev/fp<N>` nodes carry it, so the
  bind conversation (`try_bind_fingerprint_already_addressed`),
  the WBDI conversation (BOS fetch → vendor request → bridge),
  and node read/write are all fixture-testable against a modelled
  device. `lookup_fp` consults a test-only transport override so
  fixtures can drive the devfs-returned node over the model.
- The `/dev/fp<N>` control surface is two NARF-local ioctls
  (Linux `_IOC` encoding, type `'P'`, 0x50):
  `FP_IOC_CTRL_TRANSFER` (nr 0) issues one EP0 vendor control
  transfer, and `FP_IOC_GET_INFO` (nr 1) returns a packed `u64`
  (slot id bits 0..8, vendor code bits 8..16 — Synaptics 0, Goodix
  1, ELAN 2, Validity 3 — IN DCI bits 16..24, OUT DCI bits 24..32) so a daemon
  enumerating nodes can tell readers apart. The control-transfer
  argument is a 24-byte little-endian struct: `bm_request_type`
  `[0]`, `b_request` `[1]`, `w_value` `[2..4]`, `w_index`
  `[4..6]`, `data_len` `[8..12]` (in: requested length; out:
  actual length), `data_ptr` `[16..24]` (userspace buffer).
  Only vendor-type requests to the device recipient are issuable:
  standard requests (including `SET_CONFIGURATION` /
  `SET_INTERFACE`, which the driver owns) and class or
  other-recipient requests are rejected before any transfer, and
  `data_len` is capped at 4096 (the xHCI control data-stage cap).
  IN short reads are normal and return the actual count (also
  written back into `data_len`); OUT short transfers are errors,
  mirroring `send_command`'s full-transfer rule. A zero-length
  transfer has no data stage, so `data_ptr` is never dereferenced
  for one. The synchronous `ioctl` stays `Unsupported`: control
  transfers await USB transfers, so only the async `ioctl_user`
  dispatches them.
- Opening a `/dev/fp<N>` node requires the caller to hold
  `CAP_SYS_RAWIO` (Linux capability 17), checked in
  `open_instance_checked` after DAC checks, for reads as well as
  writes: reads return biometric images and writes issue sensor
  commands. The check fails closed while userspace has not
  installed the capability hook. The capability choice is a
  design decision, not a spec claim: no Linux capability names
  fingerprint sensors, and the raw sensor command channel is
  raw-hardware access. (#1237's WBDI bridge rebased onto the
  provider in the same change — its first device then gets `fp0`
  automatically.)
- `Xhci::get_device_descriptor(slot_id)` first reads the mandatory 8-byte
  descriptor prefix, validates and applies `bMaxPacketSize0` through Evaluate
  Context, then returns only a complete 18-byte Device Descriptor. Callers may
  therefore read `idVendor`/`idProduct` at offsets 8..12 without accepting a
  zero-filled short response.
- USB HID evdev identity (`hid::identity`, issue #874): the mouse,
  touchpad, generic, and evdev-registering keyboard binders resolve
  identity at bind time via `resolve_usb_identity` — `idVendor` /
  `idProduct` / `bcdDevice` from the device descriptor (USB 2.0
  §9.6.1 offsets 8..14), the product string via `GET_DESCRIPTOR
  (STRING)` (LANGID from string-0, en-US 0x0409 fallback; `iProduct
  == 0` or any fetch failure falls back to a per-class name), and a
  NARF-local phys (`usb-{port}` on a root port, `usb-{hub}-{port}`
  downstream, where `hub` is the parent hub's xHCI slot id at bind
  time) — applied with `DeviceCaps::set_identity` on `BUS_USB`,
  `uniq` empty. Binders pass the topology as `hid::identity::
  BindTopology { port, hub_port }` where their parameter count
  would otherwise exceed clippy's argument limit (touchpad), or as
  separate `port` + `hub_port` arguments elsewhere. Resolution is
  best-effort: on descriptor-fetch failure the binder keeps
  synthetic caps and the bind proceeds, so identity can never
  regress a working bind. Deliberately out of
  scope: the live boot-keyboard path feeds the shared input ring
  and owns no evdev node by design. The USB touchpad's evdev node
  (issue #2809) carries REL_X/REL_Y for the legacy first-contact
  relative cursor feed AND the slot-protocol-B MT frame
  (ABS_MT_SLOT / TRACKING_ID / POSITION_X/Y, BTN_TOUCH, clickpad
  BTN_LEFT, POINTER + BUTTONPAD props) via
  `i2c_hid_touch::build_ptp_caps` at bind and
  `i2c_hid_touch::pump_ptp_report_to_evdev` in `pump_all` — the
  same pumps the i2c-HID PTP path uses — matching Linux
  `hid-multitouch` (`mt_touch_report` / `mt_touch_input_configured`,
  torvalds/linux v7.4-rc5), which reports every contact on the one
  input device. The relative feed stays first-contact-only by
  design: the cursor is a single pointer, and multi-finger state
  reaches consumers through the MT streams (slot-B `TouchEvent`s
  on the global ring via `MtDevice::pump_ptp`, issue #2799, plus
  the evdev MT frame). Scan Time drives frame assembly in the MT
  pumps, not the relative feed.
- `Xhci::control_in` and `Xhci::control_out` identify Data and Status Stage
  completion events by their originating control-ring TRB and drain both before
  returning. A queued Status completion may never satisfy the next control TD.
  The Setup Stage TRB is retained as a third, error-only receipt: it requests
  no event, so a Transfer Event that names it is a failure (Linux
  `process_ctrl_td` ends the TD on an error against any of its TRBs). Such an
  event is latched by the EP0 owner — never the lossy shared queue — and ends
  whichever stage is being awaited as `CmdFailed(code)`; a halting code
  (Babble 3, Transaction Error 4, Stall 6) then runs `Xhci::reset_endpoint`
  for DCI 1 before the error is returned. Each stage wait, each command
  wait (Enable/Disable Slot, Address Device, Configure/Evaluate, Stop/Reset
  Endpoint, Set TR Dequeue) and each compatibility one-shot bulk/isoch wait
  is bounded at 250 ms. Linux allows commands and control stages 5000 ms
  (`XHCI_CMD_DEFAULT_TIMEOUT`, `USB_CTRL_GET_TIMEOUT`), but these waits
  re-poll on every executor round instead of sleeping, and a 5000 ms bound
  let one silent device stall a physical boot. The longer bounds return
  once the wait can block.
- A control transfer whose caller names a limit (`Xhci::control_in_within`,
  `USBDevice::control_in_within` and the same for OUT, `usb_control_msg` of
  Linux) has that for all of its stages and for its turn on the pipe, and 0 is
  no limit. Its caller sleeps: an event of endpoint 0 wakes it
  (`drivers/usb/src/xhci/control_wait.rs`), a timer at the limit, and every
  100 ms it looks whether the device is still there (every millisecond for
  the event too, at a controller without an interrupt). The class requests of
  both camera drivers are of this kind, five seconds for the controls of a
  unit (`UVC_CTRL_CONTROL_TIMEOUT`), and what the parameter `timeout` of
  uvcvideo says for PROBE and COMMIT (`uvc_timeout_param`). The requests that
  choose a configuration or a setting of a camera, or end the halt of its
  endpoint, have five seconds as well, and so has every setting that a module
  chooses with `narf_usb_set_interface` (`control::SET_TIMEOUT_MS`,
  `USB_CTRL_SET_TIMEOUT`). A module names its limit with `narf_usb_control_msg`.
- A control stage timeout (`CmdTimeout`) cancels the still-published TD
  before it is reported: under the slot's configuration claim the EP0 owner
  quarantines every DCI 1 Transfer Event for the slot, then Stop Endpoint
  (skipped when the output context already reads Stopped; a Halted context,
  or a Context State Error from Stop followed by a Halted readback, takes
  Reset Endpoint instead) and Set TR Dequeue Pointer at the canonical
  Link-boundary enqueue cursor. Readback must show Stopped at exactly that
  dequeue; only then are EP0's queued events purged and the claim released,
  so the next control transfer on the device is accepted. Any failure after
  the claim leaves EP0 terminally busy, as for `reset_endpoint`. This mirrors
  Linux `usb_kill_urb` → `xhci_urb_dequeue` → `xhci_handle_cmd_stop_ep`. The
  first 16 timeouts per controller also log the EP0 output-context state and
  dequeue, USBSTS, PORTSC, the TD's receipts and any unmatched Transfer
  Events for the slot.
- A timed-out *command* abandons its receipt and aborts the command ring
  (Linux `xhci_handle_command_timeout`): a timed-out Stop Endpoint is
  controller-fatal (`needs_recovery()` turns true and the supervisor runs
  `recover_controller`); otherwise, with CRCR.CRR set, CRCR.CA is written
  (full 64-bit write naming the executing command), CRR must clear within
  5 s and the Command Ring Stopped completion follow within 2 s, else the
  controller is reset. Once stopped, every abandoned command still on the
  ring is rewritten as a No Op Command TRB (cycle bit kept) and the
  doorbell restarts the ring; new commands queue without a doorbell while
  the abort runs. An abandoned receipt keeps its ring entry reserved until
  the controller completes the command (normally, Command Aborted, or as
  the No Op) or completes a later command (execution is in ring order, so
  a lost completion cannot pin the entry), so an entry is never reused
  while the controller may fetch it. A Command Ring Stopped completion
  completes no receipt.
- Each supervisor cycle acknowledges every root port's PORTSC change bits
  (`Xhci::ack_root_port_changes`; the write keeps the port neutral: PED,
  PR and LWS are never set), so the next connect, disconnect or link
  change raises a new Port Status Change Event (xHCI 1.2 §4.19.2; Linux
  `xhci_clear_port_change_bit`).
- Root-port reset waits 50 ms (TRSTRCY 10 ms + 40 ms, Linux `hub_port_reset`,
  same as the hub-class reset) before the first SETUP, and Address Device
  waits 10 ms after its successful completion (Linux `hub_port_init`).
- `Xhci::poll_isoch_in(token, out)` polls a TD from `begin_isoch_in`
  without waiting, as `poll_bulk_in` does: `None` keeps it staged.
- `USBDevice::{begin_bulk_in,begin_bulk_out}` submit one 1..4096-byte TD
  and return a `BulkToken`; `poll_bulk_in(token, out)` / `poll_bulk_out(token)`
  return `None` while the same TD remains active. A receive buffer must cover
  the original requested length. Polling never imposes an idle timeout.
  Receipts identify the slot generation, endpoint, private submission serial,
  direction and originating TRB. Only that TRB's exact terminal event can
  retire the submission; IN short packets are valid, malformed residue and
  error completions poison the endpoint. Copy-out precedes reuse.
- An isochronous TD whose last TRB ends with a transaction error, babble, data
  buffer error or isoch buffer overrun has only lost its packet: the caller is
  told of the error and the TD's buffer is free again. After any other failure
  the TD is stopped and retired before its buffer is used again. One isochronous
  receive or send covers a whole service interval, `burst::MAX_INTERVAL` bytes
  at most.
- The controller retains bulk DMA ownership before any scratch-buffer mutation
  or TRB publication. Dropping a token or compatibility `bulk_in/out` future,
  and timeout/error returns, do not cancel or release that ownership. A second
  submission fails before touching the scratch page or ring. Recovery requires
  an explicit stop/drain/reset contract. `USBDevice::retire_bulk(token)` takes
  a bulk or interrupt TD back whether its endpoint runs or has halted, and
  waits for others' use of the slot. `USBDevice::stop_bulk(token)` is the
  one-shot non-stream bulk cancellation path: it reserves slot configuration
  and the endpoint before awaiting Stop Endpoint and Set TR Dequeue Pointer.
  Both commands require their exact originating TRB/slot Success completion;
  output-context readback must show Stopped and the requested successor/DCS.
  Only then are old endpoint events discarded and the page/ring reopened.
  The old token becomes stale. It canonicalizes the Link-boundary enqueue
  cursor and preserves USB data-toggle state. Errors and Future Drop retain
  the endpoint/page plus the slot claim. Halted-endpoint recovery (including
  a halted EP0) is the separate `Xhci::reset_endpoint` contract below.
  `USBDevice` bulk operations reject stale slot generations. Periodic transfer
  methods cannot target bulk endpoints. The xHCI layer owns DMA cache
  maintenance and device barriers, including outer-shareable ordering on ARM.
- Isochronous transfers (`Xhci::isoch_in` / `Xhci::isoch_out`, #885) carry
  the same completion-identity contract as bulk: `begin_isoch_in` /
  `begin_isoch_out` submit one 1..4096-byte Isoch TD (SIA, IOC set,
  xHCI 1.2 §6.4.1.3) and return an `IsochToken` naming the slot
  generation, endpoint, private submission serial, direction, and
  originating Isoch TRB; only that TRB's exact Transfer Event
  (§6.4.2.1: TRB Pointer, Completion Code, residue) can retire the
  submission, latched into the endpoint's own owner state by the
  event demux — never the lossy shared transfer-event queue. Short
  Packet (CC 13) is a normal completion in either direction for
  isochronous transfers. Up to four isoch TDs may be in flight
  per endpoint (`ISOCH_PIPELINE_DEPTH`, #2060), each staging in
  its own 4 KiB DMA page; a begin while every pool slot is in
  flight is `NotReady` before touching any page or the ring. The
  compatibility `isoch_in` / `isoch_out` wait the token, and on
  timeout retire the posted TRB first — Stop Endpoint
  + Set TR Dequeue Pointer via the same coordinator as `stop_bulk`
  (`Xhci::stop_isoch`, also callable directly) — then report the
  timeout, so a late completion can never alias the next transfer.
  The stop retires the whole pipeline: Set TR Dequeue moves the
  dequeue past every posted TD, so siblings of the timed-out TD go
  stale with it. A failed stop keeps the endpoint claim closed
  rather than risking silent misattribution. The UVC pump seam
  advertises the same depth, so the pipelined receive
  (`pump_video_frames_pipelined`) runs against hardware.
- `Xhci::release_endpoint` (`drivers/usb/src/xhci/release.rs`) takes an endpoint
  off a slot whatever is in flight on it: it ends the transfers with a receipt of
  its own (`State::token`), stopping a running endpoint and resetting a halted
  one, and drops the endpoint once nothing is retained there.
- `Xhci::configure_endpoints` accepts new, distinct endpoint DCIs and refuses
  replacement of an existing endpoint without quiescence. It serializes slot
  configuration with new bulk submissions and preserves the highest existing
  DCI. Input Context and new rings are retained across a published command's
  cancellation or ambiguous failure; only the exact command TRB's successful
  completion permits adoption. An ambiguous configuration poisons the slot
  against retry/readdress rather than freeing hardware-owned DMA.
- `USBDevice` control, descriptor and endpoint-configuration operations carry
  the handle's retained generation into the controller. EP0 claims its shared
  page before mutation and releases it only after validated Data/Status
  terminal completions and copy-out. Error/cancellation keeps EP0 busy; a new
  software firmware owner cannot reuse an ambiguous TD's buffer. Disable Slot
  invalidates handles before command publication and retains all mappings.
- USB Ethernet class drivers (`r8152`, `cdc_ncm`) publish each bound device
  through `narf_net::iface::register_with_context` as `usb-rtl{N}` /
  `usb-ncm{N}`, where `N` is the driver's device-record index and the
  registration cookie is that same index. The send hook resolves the cookie
  to the bound device's own record (slot + bulk-OUT DCI) — there is no
  shared or default-device TX path. The published station address is read
  from the device at bind (never synthesised); a device that reports no
  valid address fails the bind. Link state is republished through
  `iface::set_link_metadata` as the driver samples it. `r8152` does so when
  a report of its interrupt endpoint disagrees with the state that it knows
  (`intr_callback`), and after a sleep. A device without that endpoint does
  not bind.
- `r8152` binds with a version-switched PHY init: the chip version
  decoded from the `PLA_TCR1` field selects a table of OCP/SRAM/MDIO
  register writes (EEE/ALDPS configuration, flow-control
  advertisement) executed before CR RE/TE enable; RTL8153
  VER_03–VER_06 tables are implemented, other versions run on
  reset defaults. After bind it advertises TX checksum, TSO,
  VLAN-insert and RX checksum offloads via `iface::set_offloads`;
  TX metadata the hardware cannot encode is rejected, and TCP
  super-frames fall back to the stack's software GSO splitter.
  RX checksum is decoded from the v1 RX descriptor report bits
  (`opts2` `RD_IPV4_CS` / `RD_IPV6_CS` / `RD_TCP_CS` /
  `RD_UDP_CS`, `opts3` `RX_IPF` / `RX_UDPF` / `RX_TCPF`): a
  device-verified corrupt frame is dropped in the RX pump, since
  the stack has no RX metadata consumer and a mark would be dead
  data — the drop is the outcome software verification would
  produce. The one exception is an IPv4/UDP frame with a zero
  checksum field (legal "no checksum" per RFC 768), which is
  delivered despite a UDP fail bit; contradictory descriptors
  fail closed to drop. The v1 RX walk follows Linux `rx_bottom`:
  the `opts1` length counts frame + FCS (`ETH_FCS_LEN` = 4), the
  walk delivers length − 4 bytes, and the next descriptor starts
  at the next 8-byte boundary (`RX_ALIGN`). The RTL8157 (VER_16)
  uses the v2 descriptor layout instead (16-byte `rx_desc_v2` /
  `tx_desc_v2`): RX length in `opts1` bits 17..31 counting frame
  + FCS (the walk strips the FCS and aligns segments to 16
  bytes), VLAN present-bit in `opts1` bit 3 with the TCI in the
  high half of `opts2`, all checksum report/fail bits in `opts3`;
  TX adds `opts3 = len << 4` and `opts4 = TX_SIG` with a tighter
  checksum transport-offset cap (0x3FF). RX VLAN tags are delivered in-band: with VLAN
  receive enabled the driver splices the tag reported in the RX
  descriptor back into the frame for the stack. Wake-on-LAN options are those of the device
  at bind, or none if its configuration has no remote wakeup. `ethtool` sets
  them through the `PLA_CRWECR` config window
  (`MAGIC` / link-on-wake / unicast / broadcast / multicast), and
  they decide about `power/wakeup` (see system sleep).
- `ax88179` binds the ASIX AX88179 (USB 3.0 GbE, reference PID
  `0b95:1790` only in v1) over vendor control transfers (`bRequest`
  is the access class: MAC `0x01`, PHY `0x02`, EEPROM `0x04`,
  EFUS `0x05`): MAC access packs `wValue` = register,
  `wIndex` = byte count; PHY access packs `wValue` = PHY id
  (`0x03`), `wIndex` = register. Bind runs the reset sequence
  (PHY power-up + IPRL, 500 ms, clock select, 200 ms, best-effort
  auto-detach, station-address read from `AX_NODE_ID`, bulk-IN
  queue config, pause watermarks, checksum controls, RX control,
  monitor mode, giga medium mode, autoneg restart) and publishes
  as `usb-ax{N}` with the same tombstone-detach and no-invented-
  address rules as `r8152`. TX prepends an 8-byte header (length
  + zero GSO size in v1 + padding flag when `(len + 8) %
  maxpacket == 0`); RX parses concatenated-frame bulk buffers with
  a trailing `rx_hdr` (`pkt_cnt`/`hdr_off`) and per-packet metadata
  (CRC/DROP errors and runts dropped, dummy headers skipped).
  Audit item 2 is implemented on top: the interrupt-IN endpoint
  (found by the shared r8152 finder walk) feeds a status task
  that decodes the link bit (first word, bit 16) and, on
  link-up, runs the Linux link-change sequence (TX FIFO quiesce
  poll, PHYSICAL_LINK_STATUS + PHYSR read, bulkin/medium
  programming, speed + duplex reporting); TX checksum offload
  is advertised (`tx_checksum`, RX checksum deliberately not —
  no verdict channel in `on_rx_frame_from`) and the multicast
  filter is programmed via the stack's `DeviceControl` hook
  (Linux `set_multicast` semantics, `ether_crc` filter hash).
  A device without that endpoint has its link sampled every second.
  Wake-on-LAN (magic packet, link change) and the sleep of the chip follow
  `ax88179_suspend` and `ax88179_resume`.
  VLAN and jumbo frames remain follow-ups (ungrounded per
  audit §6).
- `r8152` installs an `iface::DeviceControl` at bind, so registry
  MTU changes validate against the chip version (68..=1500 for
  FE / unknown versions, 68..=9194 / 15338 / 16362 for the GbE
  version classes, matching Linux's probe switch) and reprogram
  `PLA_RMS` to MTU + 22 (VLAN header + FCS) on GbE; FE versions
  never reprogram, matching Linux, which leaves `PLA_RMS`
  untouched for VER_01/02/07. Because `configure` is synchronous
  and USB control transfers are async, the hook records a
  pending bound that a task applies (`apply_mtu`), after a sleep
  if there is one; registry metadata commits after validation,
  with hardware following. Version-specific FIFO tuning from
  Linux's `change_mtu` variants (`PLA_MTPS`, `PLA_TXFIFO_*`) is
  programmed at the resume from a system sleep, not by this path.
- `lan95xx` is the core driver for the SMSC/Microchip LAN95xx
  USB 2.0 10/100 family (LAN9500 / 9500A / 9512 / 9514 / 9530 /
  9730 / 89530, issue #788): vendor control transport (`0xA1` /
  `0xA0`, `wValue = 0`, `wIndex = register`), lite reset in
  Linux's order, internal-PHY autoneg via `MII_ADDR` / `MII_DATA`,
  EEPROM station address (offset `0x01`), TX command-word
  framing with checksum-preamble offload, RX status-header
  framing with FCS stripping, publication as `usb-lan95xx{N}`,
  and detach. Register values are Linux-driver-observed
  (`smsc95xx.c` / `smsc95xx.h` @ cbbddb6); no public LAN95xx
  datasheet copy exists in the workspace. Deliberate limits:
  station address from EEPROM only (a device reporting no valid
  address fails the bind; the EEPROM-less fallback is a
  follow-up); external PHY fails the bind;
  RX checksum offload stays disabled (no RX verdict channel on
  the USB RX path); no TSO, no VLAN insert/strip,
  no hub-combo verification yet. The status endpoint reports link
  changes, and without one the PHY is read every second. The system
  sleep and Wake-on-LAN (link change, magic packet, unicast, multicast,
  broadcast, ARP) are in `lan95xx_sleep.rs`.
- Address Device reserves a slot before DMA setup, retains Input/Device
  Contexts plus EP0 ring/page before DCBAA publication, and adopts them only
  after the exact command TRB succeeds. Address, Configure, Evaluate, Disable
  and Enable command waits match originating command pointers. Evaluate
  Context also retains its Input Context across error/cancellation. EP0 Link
  initialization follows zeroing so the ring can wrap.
- `asix` drives the ASIX USB 2.0 Ethernet adapters of Linux's `asix`
  module: AX88172, AX88772 / A / B / C, AX88172A and AX88178, by the 39
  ids of its table. It is a derived work of Linux v6.8 `asix_devices.c`,
  `asix_common.c`, `ax88172a.c` and `usbnet.c`, with the parts of phylib
  and `mii.c` they rest on (`src/asix/phy.rs`, DP83TD510E 10BASE-T1L
  included). `asix::register()` adds it to the class registry;
  `asix::detach_all(controller, keep)` drops the adapters of a controller that
  is reset, but for those that go on after it.
  - **Tasks.** One task owns the chip: every register access, link
    change, filter, address and `ethtool` request goes through it, so
    endpoint 0 has one user. Two more move received and sent frames, one
    transfer at a time on each endpoint, and a fourth listens to the
    status endpoint where there is one.
  - **Configuration.** `DeviceControl::configure` checks the change and
    returns; the chip's task carries it out. MTUs whose frames are a
    whole number of packets are refused, as `usbnet_change_mtu` does.
    The AX88178 takes an MTU of up to 16366, the others 1500.
    Transfers longer than the 4096 bytes a controller takes at once go
    out and come in as several.
  - **Trouble.** A stalled endpoint is cleared. More than 20
    failures among 30 received transfers make the receiving pause. A
    transmit that takes five seconds is stopped and its queue dropped. An
    interface that does not come up is opened again every second.
  - **ethtool.** Link settings, pause frames, Wake-on-LAN (magic packet,
    link change), the EEPROM (read and write, magic `0xdeadbeef`) and,
    where phylink runs the PHY, Linux's seven self-tests.
  - **Differences from Linux.** `ax88172_link_reset` clears the
    full-duplex bit at half duplex, where Linux sets every other bit.
    The AX88178's jumbo frames are measured with all 16 bits of the
    length field. The AX88172A gets a random address when its own is
    invalid, and the HG20F9 stops its PHY on close, like the others. Every
    chip is opened anew on resume. A frame sent without a link is
    dropped. The hub does not suspend the port of a bound adapter.
  - Tests (`drivers/usb/asix`) run it against an adapter in software;
    QEMU emulates none.
- `Xhci::reset_endpoint(slot, generation, dci)` recovers a halted endpoint
  (DCI 1 and bulk DCIs; interrupt/isochronous are refused). Under the slot's
  configuration claim it quarantines the endpoint's retained TD (the EP0
  claim in `ControlState`, the bulk token in its `bulk_owner::State`), issues
  Reset Endpoint, requires the output-context readback to show Stopped,
  issues Set TR Dequeue Pointer at the canonical Link-boundary enqueue
  cursor, requires readback Stopped at exactly that dequeue, purges the
  endpoint's queued Transfer Events, and only then releases the retained
  claim — a recovered TD's token is stale from that point. Any error after
  the claim leaves the claim in place (endpoint terminally busy), mirroring
  the bulk-stop profile. `USBDevice::clear_endpoint_halt(endpoint)` pairs
  it with the device-side CLEAR_FEATURE(ENDPOINT_HALT) so host and device
  data toggles restart together; EP0 skips the CLEAR_FEATURE step.
- The supervisor drives root and hub enumeration to a terminal result using
  the hardware operations' individual deadlines. It does not cancel an
  in-flight owner at a whole-port deadline. A failed attempt during which a
  command or control stage timed out is charged half of the port's 8-attempt
  retry budget (two such attempts exhaust it), which bounds how long a dead device
  keeps the supervisor busy. Pending enumeration and hub-status
  waits service existing nonblocking report pumps, with bound suspended ports
  resumed before the first pump in each supervisor cycle.
- Terminal enumeration failures and device detach share slot cleanup. They
  await successful Disable Slot completion before reclaiming the reservation
  and retained DMA, so a retry can address the hardware's returned slot under
  a fresh generation. Failed or cancelled disable operations do not reclaim.
  Class probes that merely decline a device still leave its addressed slot
  available to later probes; cleanup runs only at the terminal failure.
- `Xhci::reclaim_slot(slot)` is the explicit stop/drain/removal path that
  makes a disabled slot reusable. It refuses any slot that has not
  completed Disable Slot (the completion is the hardware-quiescence
  proof). It drains the hardware event ring, zeroes the slot's DCBAA
  entry, drops the retained `Device` — releasing the device/input
  contexts, EP0 ring/page and every endpoint ring/buffer, including a TD
  still posted at teardown — purges the slot's queued events, and only
  then returns the id to the allocatable pool. A reclaimed id is always
  re-addressed under a fresh generation from the monotonic
  controller-global counter, so no prior handle can match it. Readdress
  of an owned or published-failed slot that has not been disabled is
  still refused.
- HCE recovery has two paths. `soft_recover` (no reserved slots) halts,
  resets and re-runs bring-up against the retained controller DMA.
  `Xhci::recover_controller()` is the with-devices path: under the slot
  reservation it invalidates every generation, halts + HCRSTs, zeroes
  every live DCBAA entry and drops every `Device` (all slot DMA
  released), clears retained command receipts (their ring restarts at
  cursor 0), resets the slot table, re-runs bring-up, and bumps
  `Xhci::recovery_epoch()`. Every pre-reset handle is stale by
  construction; supervisors watch the epoch to trigger wholesale
  re-enumeration. Successful bulk stop still reuses retained pages only;
  it does not free mappings or enable slot reuse.
  Live Address Device/HID fixtures hold recycled hardware slots allocated
  until Enable Slot supplies a never-used software slot, using the same
  unused-generation predicate as production Address Device. They never clear
  retired ownership. Two real address/class-bind/Disable cycles cover the
  HID-before-address order and verify the prior slot stays retired when a
  different fresh slot is addressed, independently of hardware allocation
  order. Every fixture reservation is disabled on terminal cleanup; the
  bounded HID report wait uses the scheduler's self-driven sleep bridge.
- Command/EP0 waits inspect the bounded completion queues before each single
  hardware-event demux, check deadlines throughout, and yield after at most
  32 unrelated events. Queue pressure cannot make the waiter's own draining
  evict its completion, and a continuous producer cannot bypass its timeout
  or executor yield. Unmatched events retain the existing 64-entry policy.
- Event demux serializes pop→latch/queue publication under a short IRQ-safe
  guard, so a Stop command completion cannot overtake its preceding forced
  transfer events on another CPU. A stopping bulk owner quarantines every
  event for its slot/DCI, including forced events at a successor TRB. No
  wait/pump or slot reservation occurs under this publication guard; ring
  locks release before device/latch locks. `drain_events` uses this same
  owned-aware demux and is bounded to one event-ring capacity.
- ISR demux retains exact active bulk and EP0 Data/Status completions in
  per-owner latches before the shared queues. Command-ring entries reserve a
  receipt before publication and retain their exact completion there until
  consumed. Device ownership locks are short, blocking and IRQ-safe, so another
  CPU's contention cannot send an owned completion into a lossy fallback.
  Identical duplicates are idempotent; conflicting results poison reuse.
  Command-ring entries cannot overwrite an unconsumed or abandoned receipt.
- A Transfer Event for EP0 that no control receipt latches (a late event
  for a completed or cancelled TD, or a slot without a device) is dropped
  and counted, never queued: nothing takes EP0 events from the shared
  queue, and one sitting there kept `has_pending_transfer_events()` true
  for good (Linux `handle_tx_event` drops an event matching no TD).
  Unlatched interrupt, bulk and isochronous events still queue for their
  pumps.
- The interrupt handler services each controller in Linux `xhci_irq`
  order: USBSTS all-ones, HCE or HSE is fatal (no event handled, recovery
  requested); without USBSTS.EINT the interrupt is not that controller's;
  otherwise EINT then IMAN.IP are acknowledged before the drain, at most 64
  events are drained, and ERDP is written once with EHB cleared. Ring
  pollers in task context write ERDP with EHB when they find the ring
  empty after consuming events, and every drain updates ERDP (EHB kept)
  every half segment. Interrupt moderation is 40 µs (IMODI 160).
- Reclaiming a slot (`purge_slot_events`) also drops the endpoint
  completion wakers registered for it.
- `class_registry::dispatch_probe(device, config)` evaluates exact VID/PID
  entries against the device descriptor and class-triple entries against
  Interface Descriptors in `config`. A class-only entry is an explicit
  `(0, 0)` VID/PID wildcard, not a match for an unrelated interface.
- Loadable-module matches: `class_registry::install_module_host()`
  (called from `register_initcalls`, before any module can load) installs
  the registry as the `narf_bus::module_usb` host, the backend of the
  `narf_register_usb_driver` kernel-ABI export. Module entries live in a
  separate table (64 entries, all modules together; `-ENOSPC` past it) so
  module id tables never take built-in `MAX_DRIVERS` slots. An identical
  match held by another module is `-EBUSY`; the same owner replaces its
  own. `dispatch_probe` offers a device to module entries only after every
  built-in driver declined it, in registration order, calling each probe
  through `narf_bus::module_usb::call_module_usb_probe` with
  `module_usb_token(controller, slot)` (tag `0x55` in bits 63:56,
  controller in 15:8, slot in 7:0; opaque to the module). 0 claims the
  device; any negative errno tries the next entry.
- A class driver's asynchronous bind goes through
  `class_registry::spawn_probe`. Detach of a slot, on every path, first waits
  in `wait_for_probes` until no bind of that slot runs, and the wholesale
  detach until none of the controller does, as `device_lock` keeps probe and
  disconnect of an interface apart in Linux. So a bind cannot publish an
  interface that its detach has already passed. While a supervisor waits for
  the bind of one slot it resumes and pumps the controller's other devices
  (`enumeration_wait::run`), so a keyboard works on while the bind of an
  unplugged adapter runs into its deadlines.
- Module datapath (`module_datapath`, the `narf_bus::module_usb::Datapath`
  backend behind the `narf_usb_*` kernel-ABI exports, installed with the
  registration host):
  - `open(owner, token, device, config)` mints one context per
    `(module, token)` immediately before that module's probe; a declined
    probe, `dispatch_unbind` for the slot, and `unregister_module_drivers`
    (module unload, after its exit hook) retire it. At most 32 contexts and
    32 unconsumed requests per context (`-ENOSPC`). Every hook resolves
    `(owner, token)`; another owner's token is `-ENODEV`.
  - `configure` takes endpoint addresses only; type, `wMaxPacketSize` and
    `bInterval` come from the probed configuration descriptor. Isochronous
    endpoints are `-EOPNOTSUPP`. Transfers require a configured endpoint.
  - Control requests run in kernel tasks (OUT data copied at submit, IN
    data at poll); standard `SET_ADDRESS` is refused. Bulk requests post a
    TD through `begin_bulk_*`; interrupt-IN arms once and is re-armed by
    the xHCI poll; a per-context pump task polls pending bulk/interrupt
    receipts every millisecond while any are pending. One transfer per
    endpoint (`-EBUSY`). Status is a Linux URB errno (`-EPIPE` stall,
    `-EPROTO`, `-EOVERFLOW`, `-ETIMEDOUT`, `-ENODEV`, `-ECANCELED`).
  - `cancel` stops a bulk TD through `stop_bulk` in a kernel task (an OUT
    may already have reached the device) and completes an interrupt-IN
    wait as `-ECANCELED`; control, configure and interrupt-OUT run to
    completion (`-EBUSY`). Retirement stops posted bulk TDs the same way
    and never calls module text.
  - Completion callbacks run outside every datapath lock, only through
    `call_module_usb_callback`. A completion task records the result, then
    takes the module's turn (`narf_bus::driver_match::module_upcall_turn`) for
    the callback, as the module's pollers and interrupt tasks do, and drops
    the callback when the context has gone meanwhile. `cancel` and the kicks
    of a serial or video node run inside their caller and take no turn.
  - `serial_register` publishes `/dev/ttyUSB<N>` (family code 0 ch341,
    1 ftdi_sio, 2 pl2303, 3 cp210x) backed by the context: a writer's
    bytes queue in the node's TX ring and run the module's kick callback;
    `serial_tx` drains that ring (nothing while `TCXONC` stopped it) and
    `serial_rx` feeds readers. Termios ioctls on a module node update its
    cached state only (`port::binding_for_tty` has no built-in binding).
- Feature `msc-module-only`: the attach cascade skips the built-in MSC
  binder and its class-registry entry is not registered, so BOT sticks
  (08/06/50) reach a loadable `usb-storage` module's match
  (`narf-drivers-usb-storage`). That crate's const BOT/SCSI codec is checked
  byte-for-byte against `msc`'s encoders (`drivers/usb/msc` smoke), and
  `msc` takes its interface triple and CBW/CSW signatures from it.
- Module datapath `wait` polls one callback-less bulk/interrupt request
  inline (the same per-request poll the pump uses), so a synchronous module
  path (a block request callback) never waits on the pump task. Retiring a
  context reports it through `narf_bus::module_context_retired` first.
- Feature `ftdi-module-only`: the serial cascade skips the FTDI family so
  FTDI parts reach a loadable `ftdi_sio` module's match
  (`narf-drivers-usb-ftdi`). The FTDI wire codec (`serial::ftdi`'s request
  codes, divisors, modem-control encoding) is re-exported from that crate,
  so both builds program identical values.
- Feature `ch341-module-only`: the serial cascade skips the CH341 family so
  CH340/CH341 parts reach a loadable `ch341` module's match
  (`narf-drivers-usb-ch341`, serial family code 0). The CH341 wire codec
  (`serial::ch341`'s USB ids, request codes, register addresses, LCR bits,
  baud divisor, modem-control encoding) is re-exported from that crate, so
  both builds program identical values; the module runs the built-in
  `open_plan` sequence at 115200 8N1.
- Feature `cp210x-module-only`: the serial cascade skips the CP210x family
  so Silicon Labs parts reach a loadable `cp210x` module's match
  (`narf-drivers-usb-cp210x`, family code 3). The CP210x wire codec
  (`serial::cp210x`'s request codes, line / modem-control encoding,
  `SET_BAUDRATE` / `IFC_ENABLE` builders) and the CP210x ids in
  `serial::KNOWN_IDS` come from that crate, so both builds program identical
  values. The module runs the built-in `open_plan` sequence (IFC_ENABLE,
  SET_BAUDRATE 115200, SET_LINE_CTL 8N1, SET_MHS DTR+RTS) on the first
  vendor interface.
- Feature `pl2303-module-only`: the serial cascade skips the PL2303 family
  so Prolific parts reach a loadable `pl2303` module's match
  (`narf-drivers-usb-pl2303`, serial family 2). The PL2303 wire codec
  (`serial::pl2303`'s request codes, register 0x0404, baud and line-coding
  encoders, SETUP builders) is re-exported from that crate, and the
  module replays the built-in open sequence (`serial::port::init_prefix` +
  `configure_plan` at `LineSettings::default`), so both builds program
  identical values.
- Feature `ecm-module-only`: the attach cascade skips CDC-ECM and its
  class-registry entry is not registered, so ECM functions (Comm 02/06)
  reach a loadable `cdc_ecm` module's match
  (`narf-drivers-usb-cdc-ecm`). That crate's codec (descriptor walk with
  the built-in acceptance rule, notification decode, iMACAddress decode,
  packet-filter encoding) is shared by both builds — `cdc_ecm` takes its
  request/notification constants and notification decoder from it — and
  the module replays the built-in bind order over the `narf_usb_*`
  datapath, publishing a netif with raw-frame TX/RX.
- Features `ax88179-module-only` / `r8152-module-only`: the built-in
  class-registry entries are not registered, so AX88179 (0b95:1790) /
  RTL8152-family parts reach loadable `ax88179` / `r8152` modules
  (`narf-drivers-usb-ax88179`, `narf-drivers-usb-r8152`). Their codecs
  (vendor-control/OCP packing, reset/bring-up tables, descriptor
  walks, TX/RX framing) are shared by both builds — the built-in
  drivers re-export them — and the modules replay the built-in
  datapath bring-up over `narf_usb_*`, publishing netifs. Slice-1
  scope: r8152 module bring-up runs on reset defaults (the
  version-switched USB/LPM + PHY-init tables and firmware step stay
  built-in-only); neither module advertises offloads or programs
  multicast/MTU (no module netif control hook yet).
- Feature `acm-module-only`: the attach cascade skips CDC-ACM, so ACM
  functions (Comm 02/02, protocols 00-06; 0xFF is RNDIS) reach a
  loadable `cdc_acm` module (`narf-drivers-usb-cdc-acm`) publishing
  `/dev/ttyACM<N>` via `narf_usb_serial_register` family 4. The codec
  (descriptor walk with the RNDIS-protocol guard, line coding,
  notification decode) is shared by both builds; termios/modem
  actuation for a module-owned node runs kernel-side through the
  ttyACM bridge transport seam, the byte datapath is the module's.
- Features `ncm-module-only` / `rndis-module-only`: the attach cascade
  skips CDC-NCM (02/0D) / RNDIS (all four triples) functions and their
  class-registry entries are not registered, so they reach loadable
  `cdc_ncm` / `rndis_host` modules (`narf-drivers-usb-cdc-ncm`,
  `narf-drivers-usb-rndis`). Their wire codecs (descriptor walk with the
  built-in acceptance rules, NTB-16 build/parse, RNDIS message
  encode/decode, PACKET_MSG) live in those crates; the facade takes its
  request/message constants and station-address helpers from them, so
  both builds program identical values. Module datapaths are slice-1:
  NCM is NTB-16/no-CRC/single-datagram TX (built-in negotiates
  NTB-32/CRC/batching); RNDIS is one PACKET_MSG per TX with a 5 s
  keepalive poller and no reset recovery (built-in batches TX and
  recovers via RESET). Both allocate only in probe, stamp completion
  cookies with a monotonic generation bumped on unload, and publish via
  `narf_usb_netif_register_with_context`.
- Disconnect lifecycle: the supervisor polls connection state each cycle.
  A claimed root port (or bound hub downstream port) that leaves the
  connected set is detached via `attach::detach_slot`: class bindings are
  dropped first (evdev nodes unregister; registered drivers are reached
  through `class_registry::dispatch_unbind`, a broadcast of the optional
  hook from `register_class_driver_with_unbind`; a hook reports
  failure with `Err(())` and dispatch continues past it, so one
  hook's failure never aborts detach for every class (#893) —
  a hook that panics cannot be contained (panic is fatal by
  kernel policy), so hooks must be panic-free and idempotent),
  a hub's bound subtree
  is detached recursively and its `HUBS` entry removed, then the slot is
  disabled and reclaimed (`Xhci::reclaim_slot`) so a replug re-runs
  attach from scratch. A controller recovery epoch change drops every
  binding wholesale (`attach::detach_all_bindings`) and re-enumeration
  follows; on that path the `UsbUnbindFn` hooks run first for every device
  of the controller, the pumped classes are cleared from their
  registries and every MSC device is removed and unpublished
  (`msc::unbind_all_msc`), every CDC-NCM / r8152 / CDC-ECM binding is
  tombstoned and its net iface unregistered
  (`cdc_ncm::detach_all_ncm`, `r8152::detach_all_r8152`,
  `cdc_ecm::detach_all_ecm`), and
  every UVC binding is dropped and its video node unregistered
  (`uvc::detach_all_uvc`), and every bound fingerprint reader,
  including WBDI-bridged sensors, is removed and unpublished
  (`fingerprint::unbind_all_fp`, #922).
  On the per-slot detach path, classes
  the supervisor does not pump (CCID) get
  the slot disable + reclaim but no class-registry removal yet;
  the remaining non-pumped classes keep their registries across
  recovery as well. btusb is not in that set: its unbind hook
  (`btusb::detach_btusb_slot`, registered in
  `btusb::register_initcalls`) runs on the per-slot path via
  `dispatch_unbind` (see below), stopping the pump and unregistering
  the controller (mgmt INDEX_REMOVED, sysfs removal, BTUSB_DEVICES
  removal; #890). CDC-NCM and r8152 are not in that set: their
  unbind hooks run on the per-slot path via `dispatch_unbind`
  (see below). UVC is not in that set either: its unbind hook
  runs on the per-slot path via `dispatch_unbind` (see below).
  UAC is not in that set either: its unbind hook
  (`uac::detach_uac_slot`, registered in `uac::register_initcalls`)
  runs on the per-slot path via `dispatch_unbind` (see below),
  dropping the slot's UAC devices and unregistering their sound
  cards (#1318).
- Fingerprint lifecycle (#922): per-slot detach runs through the
  class-registry unbind dispatch — `fingerprint::detach_fp` removes
  every `FP_DEVICES` entry for the slot, and its outcome reports
  whether the removed set included the pre-removal index-0 entry
  (the `/dev/fp0` name's occupant; bind only appends, so the
  occupant can only leave index 0 by being removed). This includes
  WBDI-bridged readers: recognition is stateless and binding places
  them in `FP_DEVICES`, so there is no separate WBDI teardown hook.
  The fingerprint hook is infallible and idempotent, registered with
  a never-claim probe (empty matches) so the cascade keeps binding
  fingerprint. Nodes are provider-resolved
  from the registry by index (#920, merged as #1238): removal itself
  unpublishes, and a survivor now at index 0 resolves as fp0 —
  detach performs no renumbering. Suspend/resume
  runs through the `usb-fp` async system-PM hook: prepare is a
  no-op (no pump, no background task, transfers are synchronous
  per-call); resume fails loudly with `DriverError` when the xHCI
  controller never came back while devices are still bound, and
  otherwise resets every ELAN interrupt-IN arming flag (the
  controller fan-out rebuilds endpoint state, invalidating the
  staged TRB; the next read re-arms). A device unplugged while
  suspended is not validated at resume — the supervisor's
  disconnect polling detaches it on the next cycle.
- `uvc::vendor::as_video` makes the configuration of a camera of a vendor's own class
  that `uvc_ids` lists read as class Video, before any driver, a module included, is
  offered it, and gives Logitech's units the descriptors of Extension Units
  (`uvc_parse_vendor_control`).
- `find_video_streaming_endpoints(config, link)` returns each UVC bulk/isochronous IN
  endpoint with its owning interface and alternate setting. What an isochronous one
  carries is what its SuperSpeed, SuperSpeedPlus or eUSB2 companion descriptor says, or
  its packets of a microframe (`negotiate::interval_payload`,
  `usb_endpoint_max_periodic_payload`), for as many bytes as the 24 bits of Max ESIT
  Payload can say. The ring of such an endpoint is one segment with room for all
  transfers in flight (`burst::ring_trbs`), and a stream for whose transfers there is no
  memory does not start (`ENOMEM`). That of
  SuperSpeedPlus counts at that speed alone, and that of eUSB2 for a high-speed device
  with a `bcdUSB` of 2.20 (`negotiate::Link`), of which a loadable driver hears with the
  start of a stream. The TRBs of a
  transfer are those of `xhci_queue_isoc_tx` (`burst::Td`): none crosses a 64 KiB
  boundary, the first has the burst counts, a short packet is told at each, and the
  controller gets all of them at once. The transfer ends with the first event of any of
  them (`process_isoc_td`). `xhci::context_params` makes the Endpoint Context as
  `xhci_endpoint_init` does: no Mult at a controller with large intervals, and double
  bandwidth of an eUSB2 endpoint only at a controller that has it.
  `select_video_streaming_iso_endpoint(endpoints, payload)` chooses the smallest
  alternate that satisfies the PROBE-accepted payload; when no isochronous
  alternate qualifies, activation falls back to
  `select_video_streaming_bulk_endpoint(endpoints)` (least-bandwidth bulk
  alternate, no payload gate — bulk transfers reserve no interval
  bandwidth, so the PROBE figure is not a per-transfer cap there), and
  `negotiate_and_activate_video_stream(xhci, device_index, desired)` runs the
  SET_CUR(PROBE) / GET_CUR(PROBE) / SET_CUR(COMMIT) sequence (26 bytes for UVC
  1.0, 34 for 1.1, 48 for 1.5), configures
  the accepted endpoint, issues `SET_INTERFACE`, and starts an IRQ-driven
  packet/frame pump into the camera's registered `/dev/video<N>` queue.
- A device may have several cameras, a VideoControl interface each, and a camera
  several streams. `uvc::topology::cameras` makes the chains of units and terminals
  (`uvc_scan_device` of Linux v7.4), and each output that streams has a
  `/dev/video<N>` node with the controls, inputs and Extension Units of its chain
  (`uvc_register_terms`). The first node of a chain has its controls, who subscribed
  to them and what was set for the others too (`CameraInfo::chain_of`,
  `devfs_bridge::controls_of`, `uvc_video_chain`), and all share the priorities of
  their files. `bind_cameras_with_transport` has one `UvcDevice` for each
  node; the nodes of a camera share its status endpoint, and all of them go with
  the slot. Their requests wait for each other's on the default pipe. A camera whose descriptors make
  no chain gets no node (`uvc_scan_device`). A camera that cannot be used does not keep the
  others of the device from being bound. It cannot be used if one of its streams has formats and
  none that is known (`uvc_video_init`); a stream that describes no format is left out
  (`uvc_parse_streaming`). `Camera::usable_streams` tells both drivers. A module registers a node for each stream
  with `narf_usb_video_register`; its streams take turns on the default pipe.
- The V4L2 surface drives that composition. Bind
  (`try_bind_video_already_addressed`) retains the parsed `StreamFormat`
  table on the device and installs `video_stream_ops()` on the registered
  `/dev/video<N>` node, which starts with what the camera streams by default
  (`uvc_video_init`: alternate setting 0, GET_DEF, SET_CUR and GET_CUR of
  PROBE). `VIDIOC_TRY_FMT`, `VIDIOC_S_FMT` and `VIDIOC_S_PARM` await the
  probe hook (`stream_probe_with`, `uvc_probe_video`) and report the camera's
  answer, corrected by `uvc::negotiate::fixup_control` and held to what an
  alternate setting carries (`fit_bandwidth`); `EIO` if it gives none, for
  GET_MIN and GET_MAX too. A camera that does not answer GET_CUR at bind gets no
  node, and neither does one that describes no format of `uvc_fmts` (or DV).
  An uncompressed frame has `bBitsPerPixel` for each pixel, and a frame-based
  format is compressed if it says `bVariableSize`. What is known of single cameras (`uvc::quirks`, `uvc_ids` of Linux
  v7.4) goes by the ids of the device descriptor. One that forgets its controls when
  it starts to stream has those set again that programs set or tried, of all its chains
  and in the order of the units' descriptors, until it refuses one
  (`CameraInfo::entities`, `uvc_ctrl_restore_values`).
  One that describes a control which it does not have loses it
  (`quirks::prune_controls`), and what GET_INFO says wrongly is corrected
  (`quirks::known_info`). The built-in iSight cameras have packets of their own kind
  (`uvc::Decoder`, `uvc_isight.c`). A camera that does not wake well has
  `power/control` at `on` until it is changed by hand, and one that needs no reset
  after a resume may sleep whatever `usb_quirks` says of its vendor
  (`usb_power::note_driver_knows`).
  `VIDIOC_STREAMON` awaits the start hook — which commits the camera to its
  last answer (`commit_and_activate_video_stream_with`) — *before* the device
  is marked streaming; a negotiation or activation failure fails the ioctl
  (`EIO`, or `ENODEV` when the device/controller is gone) and leaves the
  device non-streaming. If activation fails after COMMIT succeeded, the
  VideoStreaming interface is returned to alternate setting 0 before the
  error propagates. `VIDIOC_STREAMOFF` awaits the reverse teardown
  (`deactivate_video_stream`: capture-pump stop request, the end of the
  transfers in flight, `Xhci::release_endpoint` for the endpoint, then
  `SET_INTERFACE` to alternate setting 0, or `CLEAR_FEATURE(ENDPOINT_HALT)`
  for an interface with one setting; the module does the same, and starts such a
  stream with no request at all) before local buffer state is
  reset, and so does the last close of the open that has the buffer queue. The
  next STREAMON configures the endpoint anew. A bulk transfer to a camera waits
  until it ends or STREAMOFF ends it.
- The buffer queue is videobuf2's: MMAP, USERPTR (pinned from `VIDIOC_QBUF`
  or `VIDIOC_PREPARE_BUF` on) and DMABUF memory, up to 32 buffers from
  `VIDIOC_REQBUFS` and `VIDIOC_CREATE_BUFS`, as long as there is memory for,
  filled and dequeued in the order they were queued in. Every frame that the
  camera begins counts in `sequence`, so a gap there says that no buffer waited
  for some. A frame that is damaged comes with `V4L2_BUF_FLAG_ERROR`: the
  camera's error bit, a lost packet, more bytes than its buffer has, or an
  uncompressed one that is not as long as its picture. One `VIDIOC_DQBUF` at a
  time waits, which a signal or `VIDIOC_STREAMOFF` ends. `poll` for a frame
  reports `POLLERR` while nothing streams or no buffer was queued yet; `poll`
  for `POLLPRI` alone tells of events and nothing else.
- Every standard control in `uvc_ctrl_mappings` of Linux v7.4
  is one of the node's, with its data type (`ControlId::field`). Several may be
  fields of one UVC control (pan and tilt, the components of the white balance):
  each request goes to the camera once for all of them, and a set leaves the
  others. The items of the power line menu are those that the camera takes
  (`uvc_ctrl_filter_plf_mapping`). The region of interest is a `struct v4l2_rect` in the
  memory of the program (`V4L2_CTRL_FLAG_HAS_PAYLOAD`, `v4l2_ioctl::Payloads`), for
  32-bit programs too, and is listed with `V4L2_CTRL_FLAG_NEXT_COMPOUND` alone.
- The class driver tells the V4L2 layer which controls there are, each with its unit
  and selector (`v4l2_ioctl::Place`), and carries requests to any unit
  (`v4l2_ioctl::ExtensionUnits::query`). What a program reads and sets is up to
  `drivers/video/src/unit_controls.rs`, for the standard's controls and for mapped ones
  alike. A chain with several Camera Terminals has the controls of all
  (`uvc::control_units`); an id that several units have is that of the first in the
  chain, and which control decides about another is a matter of one unit
  (`uvc_find_control`). A request sends each UVC control once, in the order of the units
  in the chain and of the controls in each (`__uvc_ctrl_commit`), and stops at the first
  that the camera refuses. The value of a UVC control is asked for once, and again after the
  camera said at its status endpoint that it changed; one that GET_INFO calls
  auto-update is asked for in each request (`__uvc_ctrl_load_cur`). Files hear of the
  controls of a unit that took all that was for it.
- A camera's nodes have its name, the product and the function
  (`uvc_device::name`), the port that it is at in `bus_info`
  (`usb_make_path`), and the directory of its VideoControl interface as their
  parent in sysfs, with a `device` link. The inputs are those of its selector unit
  (`drivers/usb/src/uvc_names.rs`, `uvc_ioctl_enum_input`).
- What the camera says of a control request that it refuses
  (`VC_REQUEST_ERROR_CODE_CONTROL`) becomes the errno of the ioctl as in
  `uvc_query_ctrl`, `EPIPE` without a known reason (`uvc_ctrl::query_ctrl`). The
  module's relay names the VideoControl interface itself as unit 0x100.
- `UVCIOC_CTRL_QUERY` asks the driver of a node for a control of an Extension
  Unit (`uvc_xu_ctrl_query`) through `v4l2_ioctl::ExtensionUnits`: only one that
  the unit's descriptor names (`ENOENT`), of the size that GET_LEN gives
  (`ENOBUFS`), and only what GET_INFO says that it supports (`EBADRQC`). The
  controls of `uvc_ctrl_is_privacy_control` are `EACCES` unless the parameter
  `allow_privacy_override` of uvcvideo is set. The parameter `quirks` takes the
  place of what is known of the cameras that are bound after it.
- A camera with a status endpoint (`drivers/usb/src/uvc_status.rs`,
  `uvc_status.c`) says there when a control has another value. The kernel listens
  (`uvc_status::listen`) while the camera is in use (`devfs_bridge::camera_uses`,
  `uvc_pm_get`): it streams, a request asks it for something, or it is still at a
  control that a file set. The transfer is taken back when the last use ends, and
  after one that fails there is none before the next use. The built-in driver has it
  at its controller, and a module on the USB device that it was offered, whose
  endpoint is configured before the module carries its first request. The interval
  is corrected as in `usb_parse_endpoint`. A camera that
  leaves its button to the host has it as an input device with `KEY_CAMERA`
  (`drivers/usb/src/uvc_button.rs`, `uvc_input_init`), which goes with the camera
  and has events while the camera is in use.
  `v4l2_ioctl::control_changed` sends the events of `uvc_ctrl_status_event`: for
  controls that depend on it, then for the control itself, which the file that set
  it does not get.
- `UVCIOC_CTRL_MAP` gives a field of such a control a V4L2 id
  (`drivers/video/src/control_map.rs`, `uvc_ioctl_xu_ctrl_map`): an integer, a
  boolean, a button or a menu of up to 32 items, up to 1024 for one node. It is
  then one of the node's controls, for all who have the node open. A control has
  the name of `v4l2_ctrl_get_name` if it is a standard one
  (`drivers/video/src/v4l2_names.rs`).
- The controls of Logitech's motors and of ChromeOS's unit that `uvc_ctrl_mappings`
  lists have their V4L2 ids from the start (`drivers/video/src/standard_units.rs`,
  `v4l2_ioctl::map_standard`). For some cameras the table of `uvc_ctrl_fixup_flags`
  stands in for GET_INFO (`quirks::known_info`).
- A camera's second node (`drivers/video/src/meta_node.rs`, `uvc_metadata.c`)
  is of `V4L2_BUF_TYPE_META_CAPTURE` with a queue of its own. The capture
  pump, or the module with `narf_usb_video_header`, calls
  `v4l2_ioctl::deliver_header(node, header, sof)` for each payload that says
  something new, and delivers the frame at its end, which completes one buffer
  of each node with the same time and `sequence`.
- 32-bit programs use both nodes through `drivers/video/src/compat_ioctl32.rs`
  (`v4l2-compat-ioctl32.c`): the number of a request names its layout, with
  32-bit and 64-bit times.
- The camera is asked for the default, the least and greatest value and the step of a
  control by the first request that needs them, and not again once it told all of them
  (`Field::limited`, `uvc_ctrl_populate_cache`). At bind it is asked for GET_INFO alone,
  and for the items of the power line menu. A control whose limits it does not tell is
  listed with `V4L2_CTRL_FLAG_DISABLED` from then on, a request that needs them fails with
  the errno that the camera's refusal gives, and the next one asks again
  (`__uvc_query_v4l2_ctrl`, `uvc_ctrl_clamp`).
  So is a switch or a power line filter whose default it does not tell, which can be set
  nevertheless. The step is one of the limits. They are listed as the camera says them,
  a least value above the greatest too, and a value is held to them with the arithmetic
  of `uvc_ctrl_clamp` (`ControlState::validate`).
- Controls follow `uvc_ctrl.c`: GET_INFO tells at bind which can be set, a
  request for several is checked whole before the camera is asked for
  anything and reports `error_idx`, and a control that an automatic one has
  (exposure, focus, white balance temperature, hue) is
  `V4L2_CTRL_FLAG_INACTIVE` and `EACCES` to set. `V4L2_EVENT_CTRL` goes to
  every open that subscribed, one event for each control with its last value.
  `VIDIOC_S_PRIORITY` keeps opens of a lower priority from changing anything
  (`EBUSY`).
  The composition (bind, negotiate, activate, deactivate, pump)
  is generic over the narrow `UvcTransport` seam (control in/out, endpoint
  configuration and release, isochronous receive, bulk receive); production implements
  it on `Xhci`, and the end-to-end kernel fixture
  (`smoke_uvc_streamon_composition_e2e`) implements it on a modelled
  camera and asserts the transfer conversation through the real V4L2
  dispatch. The pump receives through a single receive call site that
  dispatches on the active endpoint's transport (`isoch_in` /
  `bulk_in`); isochronous streams whose transport advertises
  `isoch_pipeline_depth() > 1` run the pipelined receive (#808,
  `pump_video_frames_pipelined`), which adopts the video crate's
  depth-4 `IsocScheduler` over the owned-buffer receive
  (`isoch_in_owned`, one buffer per in-flight transfer, packets fed
  in submission order) and is proven by the high-bandwidth fixture
  (`smoke_uvc_isoc_pipeline_high_bandwidth`: six four-packet frames,
  `ISOC_DEPTH` transfers observed in flight at once, frames
  dequeued byte-exact and in order). Bulk streams and depth-1
  transports stay on the single-shot receive. The live `Xhci`
  transport advertises depth 4 (`ISOCH_PIPELINE_DEPTH`): each
  in-flight isochronous transfer stages in its own 4096-byte DMA
  page and completes against its own pointer-matched Transfer
  Event (#2060), so the pipelined receive runs against hardware.
- UVC suspend/resume (#807): the binders take the device's hub
  context — (parent hub slot id, downstream port), `None` on a root
  port — and `UvcDevice` records it as `hub_port`, the device-accepted
  PROBE/COMMIT values as `last_stream`, and the stream live at
  suspend as `suspended_stream`. System suspend runs the async
  system-PM hook (`uvc::register_pm`, `narf_power::system_pm`):
  prepare latches the quiesce flag (STREAMON then fails busy) and
  runs the STREAMOFF teardown (pump stop + alternate setting 0) for
  every streaming camera, recording its parameters; resume
  re-negotiates (PROBE/COMMIT) and re-activates each recorded stream
  and respawns its pump. A synchronous device-PM backstop
  (`narf_power::device_pm`, same registration) only latches the flag
  and stop-requests the pumps — it cannot do I/O, so it never selects
  alternate setting 0. Hub idle-suspend: the pump feeds
  `attach::mark_port_activity` on every completed transfer (a
  streaming camera never idles), the class suspend hook
  (`uvc::register`, `class_registry::register_suspend_hook`) vetoes
  gating a live stream (`ParkFailed`) and parks an idle camera
  (`Parked`), and STREAMON resumes a gated port before negotiating
  (`ensure_uvc_port_awake`).
- Both camera drivers make frames of a camera's transfers with
  `uvc::Decoder` (`uvc_video_decode_isoc`, `uvc_video_decode_bulk`). A frame
  ends at its EOF, when it has more than its buffer, or where the FID says that
  the next begins. A payload on a bulk endpoint has one header and takes several
  transfers; a short one ends it, or `dwMaxPayloadTransferSize` bytes. A frame's
  time is the host's at its first packet, by the clock of the parameter
  `clock` (`CLOCK_MONOTONIC`), or with `hwtimestamps` what the camera's clock says (`uvc::Clock`,
  `uvc_video_clock_update`), for which the transport tells the number of the
  current USB frame (`UvcTransport::frame_number`, `narf_usb_frame_number`).
  Packets that an isochronous endpoint loses do not end the stream; eight
  failed bulk transfers in a row do, and fail the queue. The loadable driver
  says the same of each frame that it delivers with `narf_usb_video_frame`.
  Both have the parameters `clock`, `hwtimestamps`, `nodrop`, `trace` and `timeout`
  (`/sys/module/uvcvideo/parameters`, `uvcvideo.<name>=` on the command line);
  with `nodrop=0` damaged frames are left out. `trace` has the bits of `UVC_DBG_*`:
  the log is told, at `KERN_DEBUG` and in the words of `uvc_dbg`, of a camera that is
  bound, of its controls and mappings and what it says of a maker's control, of requests for
  controls, formats and nodes, of what a status endpoint says, of
  the setting and the buffers of a stream, of how each frame ended, what its packets were
  like and how its time was made of the camera's clock (`narf_drivers_video::trace`,
  `uvc::messages`). What the loadable driver has to say goes to the log with
  `narf_usb_video_log`, which puts the camera's name before a line about its clock. What
  a stream has come to since it started is in
  `/sys/kernel/debug/usb/uvcvideo/<bus>-<device>-<interface>/stats`, in the words of
  `uvc_video_stats_dump` and as it was when the file was opened
  (`narf_drivers_video::stream_stats`). The decoder counts it for both drivers
  (`uvc::messages::Totals`), and the loadable one tells it with `narf_usb_video_stats`. What
  is in the descriptors of each camera of a device, the way from the output of a camera to its inputs and
  what is wrong with either is told by the kernel for both drivers, when the device is
  bound or offered (`uvc_names::introduce`, `uvc::topology::tell_camera`).
- UVC payload headers (1.5 §2.4.3.3) are decoded by
  `uvc::UvcPayloadHeader::parse` (mirrored by `narf-drivers-video`'s
  `PayloadHeader::decode`) for every format class: frame-based
  formats and temporally-encoded formats (H.264/VP8,
  `VS_FORMAT_FRAME_BASED`) share the §2.4.3.3 header (HLE + BFH +
  optional PTS/SCR), with frame boundaries from the FID toggle and
  EOF completion (§2.4.3.7). BFH D4 is the payload-specific bit (not
  reserved) and is surfaced, not acted on; D5 (STI) reads as
  intra-coded for temporally-encoded streams.
- Stream-based completion (#1334, UVC 1.5 §2.4.3.7 + §4.3.1.1 Table
  4-47, Stream Based Payload 1.5 §2.1/§2.2/§3.1.1): stream-based
  formats (`VS_FORMAT_STREAM_BASED`, 0x12) carry boundaries in-band,
  so FID/EOF are optional — each bit is meaningful only when the
  negotiated `bmFramingInfo` says so (D0 = FID required, sender
  toggles FID at least every `dwMaxVideoFrameSize` bytes; D1 = EOF
  may be present). The decoder (and the codec's `FrameReassembler`)
  therefore takes a `ReassemblyConfig`: in stream-based mode FID/EOF are
  honoured only per `bmFramingInfo`, and a segment completes when
  accumulation reaches the negotiated `dwMaxVideoFrameSize` —
  buffer-fullness completion, the fallback §2.4.3.7 names
  explicitly. A segment ends there. Any other frame ends as damaged when it
  has more bytes than the longest buffer that the application asked for, and
  what the camera still sends of it is left out. An EOF with nothing before it
  ends no frame. So no stream can grow the buffer unbounded. The camera chooses
  the negotiated size, so `uvc::negotiate::negotiated_frame_limit` holds it to
  `MAX_FRAME_BYTES` (2 GiB) and an uncompressed format to the length
  of its picture, as `uvc_fixup_video_ctrl` does. Where a compressed
  format has 0 there, the frame descriptor's `dwMaxVideoFrameBufferSize`
  stands in. V4L2's `sizeimage` for a compressed format is that value,
  or two bytes a pixel if that is more. Bytes that there is no memory for
  are lost, and damage the frame. The pump derives the config from the negotiated control
  retained on the device record at activation
  (`UvcDevice::negotiated`); a stream-based format is recognised
  from the retained format table (`VS_FORMAT_STREAM_BASED`
  descriptors are parsed into `PixelFmt::StreamBased` with no frame
  modes — frame size comes from Probe/Commit). Short or empty
  transfers are NOT boundaries: §2.2.1 allows empty (micro)frames
  mid-stream. STREAMON selection (#2524, Linux parity — replaces
  #2503): stream-based formats are NOT exposed to V4L2. Linux
  `uvc_parse_format()` rejects `UVC_VS_FORMAT_MPEG2TS` and
  `UVC_VS_FORMAT_STREAM_BASED` as "Not supported yet", and its GUID
  table (`uvc_fmts[]`) has no MPEG entry, so there is no MPEG-2 TS
  GUID to qualify on; the blanket 'MPEG' mapping #2503 added is
  removed rather than GUID-qualified. `StreamFormat` retains the
  stream-encoding GUID (`guid_format`, not matched), `ENUM_FMT`
  advertises no 'MPEG' entry (a stream-based-only camera falls back
  to the default table), and the probe hook knows none of those formats,
  so `S_FMT` and `STREAMON` fail (EIO) before any PROBE is sent.
  Every other format has the V4L2 name that `uvc_fmts[]` gives its GUID
  (`PixelFmt::from_guid`): YUYV, UYVY, NV12, planar 4:2:0, greyscale, Bayer,
  RGB565, depth, MJPEG, H.264 and H.265.
  `bmFramingInfo` validation (#2503,
  `VsProbeCommit::accepted_framing_valid`): a stream-based device
  answering D1 (EOF may be present) without D0 (FID required), or
  any reserved bit D7..2, fails negotiation (`ProbeFailed`) instead
  of being committed; for known frame-based formats the table says
  the control "is ignored", so the check is scoped to stream-based
  formats.
- The payload versions of a PROBE are the camera's to say: the host sends 0,
  and commits what the camera answers without judging it, as Linux does.
- btusb lives in `narf-drivers-bluetooth-btusb` (dual-build; a `.ko`
  registers its 0xE0/0x01/0x01 match through `narf_register_usb_driver`
  and drives the controller over the `narf_usb_*` and `narf_hci_*`
  exports; the crate's `module-only` feature installs no binder).
  This crate reaches it only through `bluetooth_hooks`: `set_binder`
  installs the attach-cascade binder, run at btusb's historic cascade
  position (after CDC-ECM, before fingerprint), and `set_wake_watch` the
  supervisor's per-cycle remote-wakeup watch (before the pumps). With no
  binder installed a Bluetooth device falls through to the class registry.
  `firmware_cap(name)` (crate root) is the shared trusted-loader firmware
  lookup btusb and r8152 use.
- `btusb::try_bind_btusb_already_addressed(xhci, slot_id, vendor_id, product_id,
  config)` binds the standard Bluetooth USB interface. For a recognised
  WCN6855 ID it completes the Qualcomm USB firmware/status protocol before
  running the full mandatory HCI sequence, adopting the ready controller, and
  publishing `/sys/class/bluetooth/hci<N>`. Firmware is selected from the
  verified registry using the controller-reported ROM/RAM/board identity.
  For Intel-quirk IDs it runs the btintel sequence first (Read Version
  0xFC05 → Read Boot Params 0xFC0D → `.sfi` secure-send download over
  0xFC09 → Intel Reset boot 0xFC01 → best-effort `.ddc` over 0xFC8B), and
  for MediaTek-quirk IDs the btmtk 79xx WMT RAM-code download (WMT
  PATCH_DWNLD over 0xFC6F, section-map probe + ≤250-byte flagged chunks,
  status from the 0xE4 WMT event). USB alias `0e8d:0616` enters the
  MediaTek path; setup verifies the chip register and selects the exact ROM
  revision/flavor firmware name before download. WMT length counts the flag
  plus data, raw patch flags 0/1/2 mean undone/progress/done, and events are
  polled through vendor EP0 request IN 1/value48 with the Linux 500us gap for
  empty replies. After download, endpoint reset options and WMT FUNC_CTRL
  protocol enable must succeed before generic HCI Reset. MT7663 (register
  0x80000008, read first) and MT7668 (chip register) take Linux's legacy
  path instead: WMT SEMAPHORE, and if unpatched FUNC_CTRL flag 3, the
  `mt7663pr2h.bin` / `mt7668pr2h.bin` body past its 30-byte header in ≤250-byte chunks
  flagged 1/2/3, WMT RST flag 4; then FUNC_CTRL flag 4 polled while the
  function is starting (0x420), enable unless on (0x404), and the 0xFC7A
  low-power setting. Transfers retain the original xHCI slot generation. For Realtek-quirk IDs the btrtl
  sequence (ROM version over 0xFC6D → security key id over 0xFC61 →
  epatch v1/v2 parse with the patch selected by ROM version + 1 and
  the file's project id verified against the product id's chip
  family, config bytes appended verbatim when the key id is zero →
  0xFC20 fragment download with the echoed fragment index
  verified); for Broadcom-quirk IDs the btbcm patchram upload
  (HCI_Reset → Download Minidriver over 0xFC2E → 50 ms delay →
  the `.hcd` command stream in file order → 250 ms delay); a failed
  vendor setup fails the bind. Firmware pairs are the
  `btusb_quirks::firmware_paths` names under the vendor prefix
  (`intel/`, `mediatek/`, `rtl_bt/`, `brcm/`). SCO/eSCO rides
  isochronous endpoints (issue #817): `find_bt_endpoints` records
  the isoch IN/OUT pair of every alternate setting of the HCI
  interface; bind configures the largest-budget complete alternate
  together with the base three endpoints and SET_INTERFACEs to it
  after SET_CONFIGURATION, and the registered transport carries SCO
  over isochronous TDs (`send_sco` / `recv_sco`), with
  `select_sco_alt_setting` switching down to the smallest alternate
  that fits a given payload. These run inside executor polls (the HCI
  pump), so none uses the halting `block_on`: `recv_sco` polls an iso-IN
  TD kept staged between polls (`Xhci::poll_isoch_in`) — staged only
  while a SCO/eSCO link is up, as tracked from the Connection Complete /
  Synchronous Connection Complete / Disconnection Complete events
  `recv_event` hands up (Linux `btusb_work` submits isoc IN URBs only
  while `sco_num` is non-zero) — and `send_sco` / `select_sco_alt_setting`
  bridge with `block_on_spin`. `clear_rx_waker` clears the endpoint
  wakers on the controller `register_rx_waker` installed them on, even
  if it has left the registry. A device with no isoch endpoints still
  binds; its transport refuses SCO with
  `TransportError::Unsupported`, never routing it to bulk-OUT.
- `MSC_DEVICES` entries are tombstoned on detach, never shifted: a bind
  reuses the first tombstone, so the `usb-msc{idx}` block name is stable
  across unplug/replug. Each entry carries a monotonic bind generation
  stamped at bind; a `UsbMscBlockDevice` adapter captures it and fails
  with `BlockIoError::DeviceRemoved` once its device is detached *or*
  its index is reused by a later bind — a held adapter is never served
  by the next disk to occupy its index, and a rebind of the same disk
  (a new bind, a new generation) does not resurrect it.
- `msc::detach_msc(slot_id)` is MSC's publication teardown — tombstone the
  slot's entries, then unregister the `usb-msc{idx}` disk and its partition
  children (children first) from the block registry. It is registered as a
  class-registry unbind hook (`register_class_driver_with_unbind`, BOT
  class triple) and reached via `dispatch_unbind` on the supervisor's
  detach path; MSC binding itself stays in the attach cascade, and the
  registry probe always declines. `msc::unbind_all_msc()` is the wholesale
  variant for controller-recovery teardown.
- `serial::devfs_bridge::unregister_tty_usb(index)` is the detach half of
  `register_tty_usb`: it removes the port from the ttyUSB node table and
  withdraws the `/sys/class/tty/ttyUSB<N>` kobject. Indices are not
  recycled; a replugged adapter republishes under a fresh index.
- `cdc_ncm::detach_ncm_slot(slot_id)` and
  `r8152::detach_r8152_slot(slot_id)` are the USB-Ethernet
  publication teardowns — tombstone every record bound to the slot
  (pump-stop flag set first, so a running pump exits on its own;
  the NCM pump additionally checks the tombstone at its loop top)
  and unregister each record's net iface via
  `narf_net::iface::unregister(name)`. Records are never removed:
  net-registry TX cookies are record indices, so removal would
  retarget every later device's cookie at the wrong device
  (the ECM rule); TX/RX on a tombstoned index fail closed
  (`NotNcm` / `None`). Both are registered as class-registry
  unbind hooks (`register_class_driver_with_unbind`) and reached
  via `dispatch_unbind` on the supervisor's detach path; NCM
  binding stays in the attach cascade and r8152 binding stays in
  its class-registry probe, and both probes decline nothing they
  previously accepted. `cdc_ncm::detach_all_ncm(controller, keep)` and
  `r8152::detach_all_r8152(controller, keep)` are the wholesale variants for
  controller-recovery teardown. `cdc_ecm::detach_ecm_slot(slot_id)`
  is ECM's equivalent slot teardown (same tombstone +
  unregister contract, collect-then-unregister so the net
  registry lock is never taken under the ECM registry lock)
  with `cdc_ecm::detach_all_ecm(controller, keep)` as its wholesale variant.
  Indices are not recycled; a
  replugged adapter republishes under a fresh index.
- `uvc::detach_uvc(slot_id)` is UVC's publication teardown — drop
  every `UVC_DEVICES` entry bound to the slot (capture-stop flag
  set first, so a running pump exits on its own) and unregister
  each entry's `/dev/video<N>` node via
  `video::devfs_bridge::unregister_video(index)`, which removes the
  node from the video registry by its `index` field, never by vector
  position, so no other node's minor is renumbered. It is registered
  as a class-registry unbind hook
  (`register_class_driver_with_unbind`, video class triple) and
  reached via `dispatch_unbind` on the supervisor's detach path; UVC
  binding itself stays in the attach cascade, and the registry probe
  always declines. `uvc::detach_all_uvc()` is the wholesale variant
  for controller-recovery teardown. The node leaves `/dev` and sysfs
  (`/sys/devices/virtual/video4linux/video<N>`, its links in
  `/sys/class/video4linux` and `/sys/dev/char`) with a `remove` uevent;
  its buffers are freed, a `DQBUF` that waits is `EINVAL`, and an open
  file gets `ENODEV` and `POLLHUP`. A new camera gets the lowest number
  that no node and no open file has.
- `cdc_acm_bridge::register_tty_acm(transport)` / `unregister_tty_acm(index)`
  are the publish/withdraw pair for CDC-ACM's `/dev/ttyACM<N>` nodes
  (major 166): the ACM bind path registers after its endpoints are
  configured and armed, passing an `AcmTransport` seam (production:
  `XhciAcmTransport` over the bound `CdcAcmPort`); `cdc_acm::detach_acm` /
  `clear_acm` unregister every index the removed binding published.
  Indices are monotonic for the boot, as with ttyUSB.
- `serial::port` is the bind + transfer layer for vendor USB-serial
  adapters (FTDI, Silicon Labs CP210x, Prolific PL2303, WCH CH341 —
  dispatched by exact VID/PID via `serial::identify`, which no other
  driver claims). `try_bind_serial_already_addressed` is the attach
  cascade step: it selects the first vendor-class (0xFF) interface with
  a bulk pair from the configuration blob, configures the endpoints,
  issues `SET_CONFIGURATION`, executes the family's open plan, arms the
  bulk-IN endpoint, and publishes the port via `register_tty_usb`. A
  family's open/configure plan is a pure `ControlXfer` list built from
  the family codec encoders per the vendor programming guides (FTDI
  AN120/AN232B divisor + line encodings — BM/R divisor against the
  3 MHz effective base, H against 12 MHz; Silicon Labs AN571 request
  set with the baud rate as a data stage; PL2303 CDC line coding;
  CH341 register writes). `pump_all` (supervisor cycle) moves bulk-IN
  bytes into the tty RX ring — FTDI packets have their 2-byte status
  prefix stripped into the modem cache first, other families are raw —
  and submits tty TX ring bytes as bulk-OUT, removing them from the
  ring only on transfer completion. `set_line_settings` replays the
  configure plan on the live device; settings a family cannot express
  (e.g. CP210x `SET_FLOW`) fail with a typed `PortError::Unsupported`
  rather than a silent no-op. `detach_serial` / `clear_serial` are the
  per-slot and controller-recovery teardowns. One port per device in
  this layer: multi-port chips bind their first interface.
  Suspend/resume (#763): the `usb-serial-pm` Stage::Subsys initcall
  registers an async system-PM hook (`serial::port::register_pm`).
  Prepare quiesces `pump_all`; resume — after the synchronous
  device fan-out restores xHCI — replays each bound port's bind-time
  open plan (`resume_snapshot` / `resume_replay`), rebuilt from the
  retained `settings` the reconfiguration path commits only on full
  success, so line format, modem lines and flow state survive S3.
  A port whose slot refuses the replay fails the hook with a typed
  `DriverError` without stopping the other ports; a port that
  detached while suspended is absent and gets no replay. Bind
  records the (hub index, downstream port) a port sits behind, and
  the supervisor wakes suspended hub ports for live serial bindings
  before the pumps (`resume_suspended_hub_ports`), mirroring HID
  (#840). Plan execution goes through the `ControlTransport` seam
  (production: `Xhci`; fixtures: a recording fake), which
  `cdc_acm`'s replay shares.
- `serial::devfs_bridge` implements the ttyUSB termios + modem ioctl
  surface (#756) via `FileOps::ioctl_user`, at parity with ttyS0's
  devfs contract: TCGETS / TCSETS(W)(F) and the termios2 forms
  (BOTHER rates ride `c_ospeed`), TIOCMGET / TIOCMSET / TIOCMBIS /
  TIOCMBIC, TCSBRK, TIOCSBRK / TIOCCBRK, TCFLSH, TCXONC, FIONREAD,
  TIOCGWINSZ / TIOCSWINSZ; anything else returns `Unsupported`
  (ENOTTY). The node keeps the 36-byte kernel termios image verbatim
  (line-discipline bits round-trip; this pipe has no ldisc) and
  decodes its hardware-facing subset — baud, data bits, parity,
  stop bits, CRTSCTS — into `port::LineSettings`, actuated on the
  bound device via `serial::port::set_line_settings` /
  `set_modem_lines` / `set_break_state`; B0 drops DTR/RTS as a
  hangup without reprogramming the baud. Break is grounded for FTDI
  (SET_DATA bit 14) and CP210x (AN571 `SET_BREAK`); PL2303 and
  CH341 break encodings are not modelled and return a typed
  `PortError::Unsupported`. TCXONC's TCOOFF parks the pump's TX
  drain via the node's `tx_stopped` flag. A write, and TCXONC's TCOON,
  call `serial::port::kick_tty(index)` (ttyACM: `cdc_acm::kick_tty`),
  which kicks the supervisor of the controller the port is bound on, so
  the bytes go out at once (Linux `usb_serial_generic_write` /
  `acm_tty_write`). The pumps send one 64-byte chunk per pass and kick
  again while bytes remain and output is not stopped.
- The in-kernel CCID binding is behind the `usb-ccid` feature, which is off
  by default. As on Linux, pcscd drives smart-card readers itself through
  usbfs, so a reader's interface is left unclaimed. With the feature on,
  `ccid::devfs_bridge` publishes each bound CCID reader as `/dev/ccid<N>`
  (provider hooks installed by the `usb-ccid-devfs` Stage::Subsys
  initcall; node index = `CCID_READERS` index, assigned at bind). The
  node is clone-on-open: `write` submits one raw APDU via
  `CcidReader::send_apdu` and queues the response for `read` (one
  command in flight per fd; a second `write` with an unread response
  fails Busy). Card power and status are async ioctls via `ioctl_user`
  (NARF-local, type 'C': POWER_ON queues the ATR as the next read,
  POWER_OFF, SLOT_STATUS returns present/powered/changed bits,
  SET_SLOT selects the fd's slot). Slot presence is tracked from
  `RDR_to_PC_NotifySlotChange` reports consumed by the
  `usb-ccid-supervisor` Stage::Late pump on the Interrupt-IN endpoint;
  readers without an interrupt endpoint are polled via
  `CcidReader::get_slot_status`. The bridge depends on the narrow
  `CcidTransport` seam (production: the bound reader over xHCI);
  fixtures drive the published surface against a modelled card.
- FIDO2 authenticators (CTAP2 over USB HID, issue #999) are no
  longer bound by a cascade binder. A FIDO interface is a HID
  interface whose report descriptor declares the FIDO Alliance usage
  page (0xF1D0, usage 0x01) with 64-byte Input and Output fields and
  no report IDs (`ctap::descriptor_is_fido`).
  - Like every HID interface no touch or tablet binder takes, it binds
    through usbhid in `attach::settle_outcome` and is served as
    `/dev/hidrawN`.
  - `ctap::fido_devices` finds authenticators in the
    `narf_input::hid_device` registry.
  - `ctap::open_client(dev)` builds a `narf_ctap2::Client` over
    `ctap::HidDevicePipe` with `ctap::CryptoRandom` (narf-crypto's
    HW-entropy-gated fill) for the suspend service.
  - The pipe reads 64-byte input reports from a
    `HidDevice::subscribe` sink, pumping the endpoint itself
    (`hid::raw::pump_device`), so it works with no other task running.
    It writes `0 + report` through the transport's `output_report`.
    The interrupt pair therefore has one owner, the raw binding.
- The device registry (`usbdev`) keeps Linux's `struct usb_device`
  bookkeeping for every addressed device:
  - **Bus numbers:** per controller in probe order, the USB 2 root hub
    then the USB 3 root hub when there are USB 3 ports.
  - **Root-hub-relative port numbers.**
  - **`choose_devnum` device numbers:** round-robin from `devnum_next`,
    with the root hub at 1.
  - **`devpath` and the name `busnum-devpath`.**
  - **Descriptors and strings:** the device descriptor, every
    configuration descriptor, and the manufacturer, product and serial
    strings.
  - **The active configuration, per-interface claims and current
    alternate settings.** A claim is held by a usbfs file or by a kernel
    driver under its Linux name (`attach::driver_name`: `usbhid`,
    `usb-storage`, `cdc_acm`, `hub`, ...; `narf_*` for binders Linux
    leaves to libusb).
  - **Lifecycle:** `dispatch_after_address` registers the device after
    its device descriptor read; `release_slot` and controller recovery
    remove it, and removal runs usbfs's `usbdev_remove`.
- `usb_devices_debugfs::devices_text() -> String` is
  `/sys/kernel/debug/usb/devices` (0444, `usb_debugfs_init`; Linux
  drivers/usb/core/devices.c `usb_device_dump`): per bus the root hub, then
  its tree depth-first in port order, each device's `T:`/`B:`/`D:`/`P:`/
  `S:`/`C:`/`A:`/`I:`/`E:` lines from `UsbDev`'s descriptors as
  `usb_parse_configuration` and `usb_parse_endpoint` store them (duplicates
  dropped, bInterval / low-speed bulk / maxpacket fix-ups, the
  LINEAR_{U,}FRAME_INTR_BINTERVAL quirks), the active configuration and
  altsettings, the interface claims as `Driver=` and a bound hub's port
  count as `MxCh`. `B:` is always 0/800 us: xhci-hcd claims no periodic
  bandwidth.
- `usb_sysfs` publishes the Linux topology under the xHCI's PCI
  kobject:
  - **Root hubs (`usbN`):** published at Stage::Late, so empty buses
    are listed. Each carries Linux's synthesized identity: 1d6b:0002 /
    0003, bcdDevice = kernel version, "Linux <release> xhci-hcd", and
    the PCI slot as serial. Its `descriptors` are
    `usbdev::root_hub_descriptors` (single TT, remote wakeup, 4-byte
    status endpoint).
  - **Devices:** nested under their hub, with the `usb_device`
    attributes of drivers/usb/core/sysfs.c and a uevent carrying
    MAJOR=189/MINOR/DEVNAME=bus/usb/BBB/DDD/DEVTYPE/PRODUCT/TYPE/
    BUSNUM/DEVNUM.
  - **Interfaces of the active configuration (`<dev>:<cfg>.<if>`):**
    their attributes, `modalias`, and the INTERFACE/MODALIAS uevent.
    `usb_intf` adds what sysfs.c and endpoint.c add: the current
    setting's fields (following `set_alt_setting`), `supports_autosuspend`,
    `authorized`, `interface` (string read at enumeration unless
    CONFIG_INTF_STRINGS), `iad_*`, one `ep_XX` per endpoint (`ep_00` on
    devices), `driver` links (devices to `usb`, interfaces to their
    claim's driver or `usbfs`) with back-links in
    `/sys/bus/usb/drivers/<name>/`, and the root hub's own hub interface
    `<bus>-0:1.0` from `usbdev::root_hub_record`. LINUX-GAP: no `power/`
    under endpoints, no bind/unbind uevents.
  - **Ports (`usb_port`):** `<hub>-port<N>` under each bound hub
    interface (root hubs and `attach::bind_hub`) with `connect_type`,
    `location` (no ACPI `_UPC`/`_PLD`: unknown / 0), `state`,
    `over_current_count` (PORTSC.OCC, hub `C_PORT_OVER_CURRENT`, with the
    hub interface's change uevent), `quirks`, `early_stop` (two failed
    attempts, then ignored), `disable` (PORTSC.PP via
    `Xhci::set_port_power`, hub `PORT_POWER`; applied by the supervisor),
    `usb3_lpm_permit` on SuperSpeed ports (see USB 3 LPM), `peer` links
    by Linux's location-less default rule and `device`/`port` links.
  - **Links and events:** devices and root hubs are linked from
    `/sys/bus/usb/devices` and `/sys/dev/char/189:<minor>`; interfaces
    from `/sys/bus/usb/devices`. Add and remove uevents are emitted.
  - **Removal:** it follows the recorded publish path, children first.
  - **More `usb_device` attributes (`usb_sysfs_ext`):** `bmAttributes`
    of the active configuration, `quirks` with the writable
    `avoid_reset_quirk` (`udev->quirks`, below), `urbnum`
    (URBs submitted to the slot since Enable Slot, `usb_hcd_submit_urb`:
    one per control transfer, class-driver TD and usbfs URB), `removable`
    (`set_usb_port_removable`: a compound hub's `DeviceRemovable` bit,
    else "unknown", as for root ports), `ltm_capable`
    (`usb_device_supports_ltm` on `UsbDev::bos`) and `rx_lanes` /
    `tx_lanes` (`UsbDev::{rx,tx}_lanes`: PORTLI RLC/TLC + 1 on a USB 3.1+
    root port, the extended port status on a SuperSpeedPlus hub, else
    1). Root hubs: `ltm_capable` from HCCPARAMS1.LTC on USB 3, lanes 2 on
    a USB 3.2 host (`Xhci::usb3_minor_rev`), else 1.
  - **BOS (`bos`):** `usbdev::register` reads it for bcdUSB >= 0x0201
    unless `USB_QUIRK_NO_BOS` (`usb_get_bos_descriptor`: 5-byte header,
    then the set, capped at one page; the walk stops at a capability
    shorter than `bos_desc_len`) and keeps `Bos::lpm_capable`
    (`usb_device_supports_lpm`).
  - **Quirks (`usb_quirks`, tables in `usb_quirks_table`):**
    `usbdev::register` sets `udev->quirks` from drivers/usb/core/quirks.c's
    `usb_quirk_list` (plus `usb_amd_resume_quirk_list` on an AMD Taishan
    or Yangtze root port), toggled by `usbcore.quirks` (`VID:PID:letters`, 0644,
    `quirks_param_set`), before it reads the configurations; the
    interface list is matched once they are read. `usb_quirks::of*`
    answers consumers. Honoured: STRING_FETCH_255, RESET_RESUME (reset
    after every resume), NO_SET_INTF (usbfs), RESET (persist
    off, no reset after a sleep),
    HONOR_BNUMINTERFACES, DELAY_INIT, LINEAR_{U,}FRAME_INTR_BINTERVAL
    (xHCI endpoint context), DELAY_CTRL_MSG (xHCI control path),
    IGNORE_REMOTE_WAKEUP (never asked to wake), DISCONNECT_SUSPEND (the port
    goes off in a system sleep), HUB_SLOW_RESET, NO_BOS, FORCE_ONE_CONFIG, WINDOWS_CONFIG_REQ_SIZE.
    ENDPOINT_IGNORE leaves the endpoints of `usb_endpoint_ignore` out of
    `UsbDev::parsed_configs`, which drivers, usbfs and sysfs work with; the
    raw descriptors keep them. Behind a hub with
    SHORT_SET_ADDRESS_REQ_TIMEOUT a device on an EHCI, OHCI or UHCI
    controller has 500 ms to take its address, not 5 s. An xHCI gives up
    after 250 ms behind any hub. NO_LPM makes the device one without link
    power management (`bos::supports_lpm`).
  - **USB 2 link power management (`usb2_lpm`, `xhci/l1.rs`):** the xHCI lets
    the link of a device go into L1 between two transfers
    (`xhci_set_usb2_hardware_lpm`). It takes a full or high speed device on a
    root port that is not a hub and is `lpm_capable`, an xHCI 1.0 controller,
    and a port whose Supported Protocol Capability has HLC. The port gets HIRD,
    or with BLC a BESL, PORTHLPMC and the Max Exit Latency of the slot. It is
    on from the enumeration if the BOS says BESL. A port that is built in
    counts in Linux too, but its `connect_type` is unknown here. It goes off
    before the port suspends, in a system sleep, with the configuration and
    with the device, and comes back when the device resumes. `power/` has
    `usb2_hardware_lpm`, `usb2_lpm_l1_timeout` and `usb2_lpm_besl` for such a
    device; the supervisor carries out a written `usb2_hardware_lpm`.
  - **USB 3 link power management (`usb3_lpm`, `xhci/lpm.rs`):** the link of a
    SuperSpeed device goes into U1 or U2 between two transfers
    (`usb_enable_lpm`, `xhci_enable_usb3_lpm_timeout`). It takes a controller
    with `XHCI_LPM_SUPPORT` (`LpmHost`: all of Intel and Zhaoxin, the VL805,
    and a DWC3 with `snps,usb3_lpm_capable`), and a device whose BOS has exit
    latencies, with no NO_LPM, on hubs that can do it too. On Intel it may be
    behind one hub, on Zhaoxin behind none. Firmware can bar a root port (the
    `_DSM` of the port). `Usb3Lpm` has the latencies of the path; the device
    gets them with SET_SEL, the controller as the Max Exit Latency of the slot.
    The endpoints in use decide the timeouts of the port, so U1 and U2 are off
    while endpoints are added and while SET_INTERFACE or SET_CONFIGURATION runs.
    `Xhci::control_out_generation` sees these requests from any driver
    (`usb3_lpm::Change`). A new configuration gets U1 and U2 once its drivers
    are bound (`usb3_lpm::configured`), and so does a device after a reset. A
    driver with `disable_hub_initiated_lpm` leaves the start to the device
    (`usb3_lpm::disables_hub_lpm`,
    `class_registry::disables_hub_lpm`; a module says so with
    `DRIVER_DISABLE_HUB_INITIATED_LPM`). A device that can do it has
    `usb3_hardware_lpm_u1` and `usb3_hardware_lpm_u2` in `power/`; the
    supervisor carries out a written `usb3_lpm_permit`. A link in U1 or U2 goes
    to U3 in a suspend. Before a reboot or power-off, U1, U2 and L1 go off for
    every device that is not suspended (`usb_port_shutdown`, a shutdown hook of at
    most about 10 s).
  - **Shutdown (`host_shutdown`):** before a reboot, a power-off or a kexec the
    disks write their caches (`sd_shutdown`, up to 60 s for each), the ports leave
    link power management, and then every host controller stops
    (`usb_hcd_pci_shutdown`), and does no DMA and signals nothing afterwards.
    An xHCI halts (`xhci_shutdown`). Lynx Point-LP, Wildcat Point-LP and the PCHs of
    Tiger Lake and Alder Lake are reset too, the first two go to D3hot, and they and
    Panther Point give the shared ports back to the EHCI controller. An EHCI halts
    with all ports off and gives them to the companions, an OHCI and a UHCI are
    reset. The controller is out of reach from then on: its supervisor and the
    drivers wait, and nobody resets or starts it again.
  - **`power/` (`usb_power`):** the generic runtime-PM group
    (`narf_power::runtime_pm_sysfs`) plus `autosuspend`, `level`,
    `connected_duration`, `active_duration` and, except on hubs,
    `persist` (see system sleep). `control` / `level` and the delay drive
    the idle pass: "on" or a negative delay keeps the device's hub port
    out of `idle_suspend_pass` and resumes it; the delay replaces the
    fixed window per port (`idle_suspend_candidates_by`,
    `next_idle_suspend_at`). Defaults: delay `usb_power::AUTOSUSPEND_DELAY_S`
    (`/sys/module/usbcore/parameters/autosuspend`, 30 s, applied to
    devices that attach later), "auto" on hub ports and "on" on root
    ports and for HID devices, which the pass never suspends. A hub is "auto"
    everywhere, with a delay of zero unless autosuspend is off.
  - **Authorization (`usb_authorization`):** root hubs carry
    `authorized_default` (`hcd->dev_policy`, from
    `usb_authorization::AUTHORIZED_DEFAULT`, i.e.
    `/sys/module/usbcore/parameters/authorized_default`),
    `interface_authorized_default` and `authorized`; devices and
    interfaces `authorized`; `/sys/bus/usb/drivers_probe` probes a named
    interface. `dispatch_after_address` decides before
    `usbdev::register`; an unauthorized device is registered but returns
    `Unbound` with no configuration set and no class bound. A decision
    ends with its device: when its port is seen empty, when it could not
    be attached (an approval), and after a controller reset when the
    device found there has other descriptors or another serial number
    (`descriptors_changed`) or the port stays empty for 2 s
    (`HUB_DEBOUNCE_TIMEOUT`). A device whose port reports a connect change
    is detached unless the port is enabled and the device still answers with
    its descriptors and serial number
    (`hub_port_connect_change`). After a system sleep each device is asked
    for its device descriptor. The
    supervisor applies written values in place (`run_pending`):
    `attach::unconfigure_in_place` (usbfs claims dropped, classes and hub
    subtree unbound, endpoints dropped, SET_CONFIGURATION 0; slot and
    device number kept, only interface uevents) and
    `attach::configure_in_place` (the bind phase again). Interfaces start
    at the bus default per configuration; an unauthorized one is
    stripped from the binders' view (`usb_intf::strip_interfaces`),
    refused by raw HID and by usbfs (ENODEV); deauthorizing one forces
    its unbind (`attach::unbind_interface_forced`). A root hub's
    `authorized` unconfigures it: its devices disconnect, its interface
    and ports go. LINUX-GAP: stores act asynchronously; a whole-device
    class binder lets go of every interface and is bound again; a busy
    endpoint falls back to re-enumeration. Decisions end when the port
    disconnects.
- `attach::settle_outcome` runs after the class cascade:
  - **A binder took the device:** it records configuration index 0 (the
    binders' choice), claims the interfaces the binder holds (its one
    HID interface for HID binders, every non-HID interface otherwise),
    then binds the remaining HID interfaces through usbhid.
  - **No binder took it:** the device is no longer released. Its
    configuration is chosen as `usb_choose_configuration` chooses (the
    first whose first interface is not vendor-specific on a non-vendor
    device, else the first) and set. Its HID interfaces bind through usbhid
    (`AttachOutcome::RawHid`): keyboards, mice, consumer controls, game pads
    and authenticators alike. A boot keyboard whose report descriptor cannot
    be used goes to usbkbd. Else the device stays addressed for usbfs
    (`AttachOutcome::Unbound`). The supervisor counts both as claimed.
- `hid::raw` is usbhid, on every host controller (`bind_interface`). An
  xHCI's supervisor pumps it with `pump_all`, that of an EHCI, OHCI or UHCI
  with `pump_legacy` (a halted endpoint is cleared and armed again). DWC2 has no
  enumeration yet, so nothing binds there. The bound device is offered to
  the input drivers (`HidDevice::bind`) for its evdev nodes:
  `narf_input_driver::playstation` for Sony's controllers, else hid-generic.
  - Before anything is sent, `narf_hid::quirks::ignored` says whether the
    device is for HID drivers at all; `quirks::lookup` gives its flags, and
    `narf_hid::fixup` corrects its descriptor. A boot keyboard or mouse is
    never asked for a report (`NOGET`), and a boot keyboard starts with its
    LEDs off.
  - Parameters (`hid::params`): `hid.ignore_special_drivers` (0600),
    `usbhid.quirks` (0444, `0xVID:0xPID:0xQUIRKS` of up to four devices),
    and `usbhid.{mousepoll,jspoll,kbpoll}` (0644), the polling interval of
    devices bound from then on.
  - `parse_interface` reads the HID class descriptor and the interrupt
    endpoints.
  - Binding: SET_IDLE(0), GET_DESCRIPTOR(REPORT), configure the
    endpoints, register the `hid_device`, bind its input driver once the
    pump can find the device, arm interrupt IN for `hid_find_max_report`
    bytes (at least the max packet). The device has usbhid's identity:
    name manufacturer + product or `HID vvvv:pppp`, phys
    `usb-<pci slot>-<devpath>/input<n>`, uniq the serial, version bcdHID,
    the country code, and `sysfs_parent` the interface's path.
  - `UsbHidTransport` is `usbhid_output_report` (interrupt OUT, a
    leading 0 ID not sent but counted) and `usbhid_raw_request`
    (GET/SET_REPORT, with ID 0 kept in `buf[0]` and counted). Its
    `request_output` puts that 0 in front of a report without an ID.
    Interrupt-OUT reports go one at a time: the endpoint has one buffer.
    One that takes longer than 5 s is taken back on EHCI, OHCI and UHCI; on
    xHCI the next one waits until it is over. Unbinding ends the wait.
  - `hid::usbkbd` gets a boot keyboard whose report descriptor cannot be
    read or does not parse, if its one endpoint is an interrupt IN
    (`usb_kbd_probe`). The claim is `usbkbd`'s. It has an evdev node with the
    keys of `usb_kbd_keycode` and five LEDs, which go out by SET_REPORT, and
    no `/dev/hidrawN`. After a reset it is unbound and probed again. Linux
    does not ask for the boot protocol; here SET_PROTOCOL is sent, and a
    refusal is ignored. A device that `hid_ignore` names is left alone, while
    Linux's usbkbd would take it.
  - Raw-bound devices stay out of idle suspend.
  - The interfaces that a driver of their own takes are registered too, and
    their reports teed: PTP and RMI4 / Elan touch pads and Wacom
    tablets with `publish` and `tee`. So every HID interface but usbkbd's has
    a `/dev/hidrawN`.
  - `unbind_interface` releases one interface's binding (usbfs
    DISCONNECT, a deauthorized interface) and `detach` those of a device.
    The interface's pump gate stays closed from then on
    (`PumpGate::UNBOUND`), and on EHCI, OHCI and UHCI the armed transfers
    are taken back; on xHCI they go with the endpoints. `drivers_probe` and
    usbfs CONNECT bind the interface again.
- `usbfs` is Linux `drivers/usb/core/devio.c`:
  - **Nodes:** `/dev/bus/usb/BBB/DDD` for every root hub (devnum 1) and
    registered device, from a devfs provider (`usbfs-devfs`,
    Stage::Subsys). Character major 189, minor `(bus - 1) * 128 +
    dev - 1`. Nodes start at devtmpfs's `0600 root:root`; udev's mode,
    owner and `system.posix_acl_access` persist per device until it is
    removed.
  - **`read`:** the device descriptor, then every configuration
    descriptor, at the file offset.
  - **ioctls,** each with devio.c's checks in its order: CONTROL, BULK,
    SUBMITURB, DISCARDURB, REAPURB, REAPURBNDELAY, CLAIMINTERFACE,
    RELEASEINTERFACE, SETINTERFACE, SETCONFIGURATION, GETDRIVER,
    CONNECTINFO, CONNINFO_EX, GET_SPEED, CLEAR_HALT, RESETEP, RESET,
    IOCTL (DISCONNECT, CONNECT, the hub's HUB_PORTINFO), DISCONNECT_CLAIM,
    CLAIM_PORT, RELEASE_PORT, DISCSIGNAL, DROP_PRIVILEGES,
    GET_CAPABILITIES, ALLOC_STREAMS, FREE_STREAMS, FORBID_SUSPEND,
    ALLOW_SUSPEND, WAIT_FOR_RESUME. A fd without write access gets EPERM;
    reaping works after disconnect; unknown commands are ENOTTY.
  - **GET_CAPABILITIES** is ZERO_PACKET, NO_PACKET_SIZE_LIM,
    REAP_AFTER_DISCONNECT, DROP_PRIVILEGES, CONNINFO_EX and SUSPEND: no
    MMAP, no streams, no scatter-gather, no BULK_CONTINUATION (as on every xHCI
    host).
  - **Runtime PM:** an open file keeps the device awake. ALLOW_SUSPEND ends
    that until FORBID_SUSPEND, which resumes the device, or until
    WAIT_FOR_RESUME returns, once the device resumed or is gone
    (`usbfs::keeps_awake`, `notify_resume`).
  - **URB engine (`usbfs::engine`):** per-file queue, ordered per
    endpoint; the oldest URB of an endpoint is posted in page-sized TDs
    with bulk receipts (`Xhci::begin_bulk_*` / `begin_interrupt_*`), so
    every URB can be stopped (DISCARDURB, a sync timeout, release). A
    short IN packet ends a URB (`-EREMOTEIO` with SHORT_NOT_OK);
    ZERO_PACKET adds a zero-length packet. A failed bulk transfer unlinks
    its queued continuation URBs (`-ECONNRESET`) and refuses more with
    EREMOTEIO until a new transfer. A STALL, babble or transaction error
    recovers the endpoint's host side (Reset Endpoint + Set TR Dequeue)
    before the next TD, as the Linux xHCI driver does. Disconnect gives
    every pending URB back with `-ESHUTDOWN`. Buffers count against a
    16 MiB budget (`usbfs_memory_mb`), ENOMEM beyond it and for a buffer the
    heap cannot serve. Control URBs and CONTROL run to completion in the
    submitting ioctl.
  - **Endpoints:** an interface's current-setting endpoints are
    programmed when a file first claims it; SETINTERFACE and
    SETCONFIGURATION drop the old endpoints (`Xhci::drop_endpoints_*`)
    and program the new.
  - **Root hubs:** standard requests are emulated (`rh_call_control`'s
    device part); interface 0 belongs to `hub`, which answers
    HUB_PORTINFO.
  - **Gaps (`// LINUX-GAP`):** no isochronous URBs (EINVAL after Linux's
    checks); RESET of a device is EIO (no in-place port reset yet);
    control stages keep the controller's fixed 250 ms bound; DISCSIGNAL
    and URB `signr` signals are not sent; kernel drivers are not probed
    against a new configuration; DISCONNECT releases only raw-HID
    bindings (EBUSY for a device-wide binding); NARF hub enumeration
    does not skip a claimed port.
- WBDI fingerprint readers (issue #919): `wbdi` recognises a
  sensor by its MS OS 2.0 Compatible-ID (WINUSB with a WBDI
  sub-compatible-ID) and runs last in the attach cascade, after
  the VID/PID table bind — it catches only readers the table
  missed and never shadows a table bind. Recognition alone
  configures nothing; the cascade bridges a recognised reader
  into the fingerprint stack via
  `fingerprint::try_bridge_wbdi_already_addressed`, which
  discovers endpoints generically for the `FpVendor::Wbdi`
  vendor (bulk-IN + bulk-OUT preferred, interrupt-IN fallback —
  a design choice, not a spec claim, since no public spec pins
  a WBDI sensor's endpoint shape), issues SET_CONFIGURATION,
  configures the endpoints, and registers a
  `FingerprintDevice` in `FP_DEVICES`, which publishes as
  `/dev/fp<N>` by registry index via the devfs provider
  registry — the same consumer surface a table-bound reader
  gets. The bridge is non-fatal: on failure the outcome is
  still `WbdiFingerprint` and the slot stays alive as
  recognition alone left it, and a reader with no usable
  endpoint is never registered. The pre-#919 `WBDI_DEVICES`
  registry was deleted in the same change: it had no consumer
  anywhere in the tree, so it stranded every recognised reader.
  Detach removal for `FP_DEVICES` is the #922 follow-up, shared
  with the table path (append-only for now).

- xHCI extended capabilities after bring-up (`xhci::ext_caps`, Linux
  `xhci_ext_cap_init`): `find_next_ext_cap` is `xhci_find_next_ext_cap`
  over a bounds-checked `CapSpace`. On the `XHCI_INTEL_USB_ROLE_SW`
  controllers (Intel 0x22b5, 0x9d2f, 0x5aa8) the Intel vendor capability
  (id 192) becomes the `intel_xhci_usb_sw` platform device under the
  xHCI's PCI node (platform `uevent` / `modalias`, `subsystem` and
  `driver` links, `/sys/bus/platform` links, runtime-PM `power/`), whose
  `roles::intel_xhci` driver registers the `intel_xhci_usb_sw-role-switch`
  USB role switch (software node `intel-xhci-usb-sw`, userspace control
  allowed). `set` (async) resumes the device (`get_sync`), programs
  `DUAL_ROLE_CFG0` under the ACPI global lock (taken with sleeps between
  attempts, released before any await) and reads
  `DUAL_ROLE_CFG1.HOST_MODE` every 5-10 ms (`usleep_range`) for up to 1 s
  (`-ETIMEDOUT`); `get` decodes CFG0; Cherry Trail's managed software node `sw_switch_disable`
  leaves the DRD config untouched. A failure to create the device is
  logged and does not fail the host controller. The device role switches
  the port to the xDCI, for which NARF has neither a controller driver nor
  a gadget stack.

## Scope

### Target laptop USB profile (silicon validation pending)

| USB ID | Device | In-tree path | Remaining validation |
|---|---|---|---|
| `05e3:0610` | Genesys Logic USB 2.0 hub | Hub class enumeration, multiple-TT flag, TT think-time propagation, downstream route addressing | Boot on the target xHCI controller and enumerate every downstream port |
| `27c6:6594` | Goodix USB2.0 MISC fingerprint reader | Explicit Goodix match, vendor-class bulk-IN/bulk-OUT transport, `/dev/fp0` handoff | Userspace Goodix MOC enrol/match protocol |
| `138a:0011` | Validity VFS5011 fingerprint reader | Explicit Validity match (single authority table, #918), vendor-class bulk-IN/bulk-OUT transport, `/dev/fp0` handoff | Userspace Validity enrol/match protocol; silicon validation on a VFS5011-fitted machine |
| `10ab:9309` | USI/Qualcomm WCN6855 Bluetooth | Explicit WCN6855 quirk match, runtime version/status query, rampatch + board-NVM USB download, full mandatory HCI bring-up, ready-controller registration, and `hci<N>` sysfs publication | Production-sign the imported firmware and validate the full sequence on silicon |
| `8087:0032` | Intel AX210 Bluetooth (Renoir target) | Explicit Intel quirk match, version-TLV + boot-params read, `.sfi` secure-send download + Intel Reset boot + `.ddc` config, full mandatory HCI bring-up, ready-controller registration, `hci<N>` sysfs publication, HCI pump | Stage the `intel/ibt-*` blobs and validate the full sequence on silicon |
| `0e8d:0616`, `0e8d:7922` | MediaTek MT7922 Bluetooth (Phoenix target) | Explicit MediaTek quirk match, WMT 79xx RAM-code download (section probe + flagged chunks), full mandatory HCI bring-up, ready-controller registration, `hci<N>` sysfs publication, HCI pump | Stage the `mediatek/BT_RAM_CODE_MT7922_*` blob and validate the full sequence on silicon |
| `30c9:00cd` | Luxvisions integrated camera | Generic UVC bind, `/dev/video<N>` registration, PROBE/COMMIT negotiation, streaming-alternate selection, USB 2.0 high-bandwidth xHCI programming, and frame delivery | Validate negotiation and end-to-end isochronous video capture on silicon |

The `1d6b:0002` and `1d6b:0003` entries are synthetic root hubs exposed by
the host controller and are not matched as downstream USB devices.

### WCN6855 firmware staging

For bring-up, import the Qualcomm tree and place both the generic WCN6855
files and the QCA2066 board-ID fallback in the initramfs:

```sh
cargo narf firmware import-firmware --vendor qca --clean
cargo narf build image --arch=x86_64 \
  --initramfs-firmware 'qca/*' \
  --initramfs-firmware 'qca/QCA2066/*'
```

The second glob is required for board IDs `030a`/`030b`; firmware globs are
single-directory patterns, so `qca/*` does not cross into `qca/QCA2066/`.
`import-firmware` produces developer-only unsigned NARF trailers, while the
production image must use externally generated signatures and a configured
`NARF_FIRMWARE_TRUSTED_KEYS` set. The two-pattern bundle was boot-validated
with 146 Qualcomm entries and a successful `firmware-scan-initramfs` pass;
the USB download itself remains a target-silicon gate.

### Landed
- **xHCI** (`xhci`): MMIO bring-up, BAR mapping, command/event ring
  setup, device enumeration.
- **HID** (`hid`): Boot keyboard report decoder, modifier+keycode
  state tracking, usage-table mapping for alphanumeric input.
- **HID Boot Mouse** (`hid::mouse`): HID 1.11 §B.2 boot-mouse report.
  <https://www.usb.org/document-library/device-class-definition-hid-111>
  decoder (3-byte: button mask + signed dx/dy), Set-Protocol(Boot)
  attach via xHCI control-IN, descriptor-walker that locates the
  HID/Boot/Mouse interface (class 0x03 / sub 0x01 / proto 0x02) and
  its interrupt-IN endpoint, diff-on-button-or-delta translator that
  emits `narf_input::PointerEvent`s onto the global ring. Held
  buttons with zero motion are silent (auto-repeat is a userspace
  concern). Wheel byte (extra report byte some mice send in boot
  mode) is accepted on the wire but discarded — vertical/horizontal
  wheel + multi-touch land with the Report-Descriptor parser.
- **MSC** (`msc`): Bulk-Only Transport CBW/CSW codec, INQUIRY,
  TEST UNIT READY, REQUEST SENSE, READ CAPACITY(10), READ(10),
  WRITE(10). Bind issues GET MAX LUN (BOT §3.3; any failure means a
  single LUN) and binds every populated LUN as its own block device —
  empty slots in a multi-LUN reader are skipped, not fatal. A LUN
  whose READ CAPACITY(10) saturates at 0xFFFFFFFF escalates to READ
  CAPACITY(16); LUNs past 2 TiB use the 16-byte READ(16) / WRITE(16)
  command forms with 64-bit LBAs throughout the driver and adapter.
  A LUN's blocks are a power of two from 512 to 65536 bytes, over BOT and UAS
  alike; zero stands for 512, and a LUN that reports any other size is
  a disk of no size that only `/dev/sg*` reaches (`sd_read_capacity`).
  A LUN that saturates READ CAPACITY(10) and refuses READ CAPACITY(16)
  has 0xFFFFFFFF for its last block.
  The driver's read/write entry points chunk arbitrary-size requests
  internally into sequential BOT commands of at most 4 KiB (also at
  most eight logical blocks, and one block where a block is larger), so no caller has to split; the
  `BlockDeviceSync` adapter keeps one per-device claim held for the
  entire request. This supports 16 KiB btrfs metadata on both
  512-byte and 4 KiB logical-block media without exceeding the xHCI
  DMA buffer. The adapter also performs SYNCHRONIZE CACHE(10) for
  `flush()` and WRITE with the FUA bit for `write_fua()`, so its
  advertised Flush/FUA capabilities are issued on the wire (#829).
  FUA requests use the same bounded chunks and whole-request range
  validation as ordinary writes; every chunk carries FUA and the
  claim remains held until completion.
  Error recovery follows BOT §5.3/§6: a stalled pipe is cleared on
  both sides (host Reset Endpoint + device CLEAR_FEATURE) before
  the CSW is read; a Command Failed status is drained with REQUEST
  SENSE and the command retried once when the sense is a transient
  condition (UNIT ATTENTION, or NOT READY while the medium spins
  up) — any other sense fails the command with the parsed sense
  attached; a Phase Error or an invalid CSW triggers Reset
  Recovery (Mass Storage Reset + both pipes cleared) and one
  retry. The BOT exchanges sit behind a `BotTransport` seam so the
  conversation is fixture-testable without an xHCI.
- **UAS** (`uas` + `uas_transport`, #833): USB Attached SCSI with
  xHCI bulk streams, bound first on SuperSpeed links. Detection
  (`find_uas_endpoints`) walks the blob for the first interface with
  the UAS triple (class 0x08, subclass 0x06, protocol 0x62) and
  binds its four bulk pipes — command OUT, status IN, data-in IN,
  data-out OUT — by Pipe Usage descriptor (`bDescriptorType` 0x24,
  pipe IDs 1..=4), never by endpoint number or descriptor order
  (Linux `uas-detect.h`); duplicate pipe IDs, direction
  contradictions, and non-bulk endpoints are rejected to BOT.
  `negotiate_streams` takes the minimum stream capacity over the
  three streamed pipes (status, data-in, data-out — the command
  pipe takes no streams, as in Linux `usb_alloc_streams`) from each
  endpoint's SuperSpeed companion, clamps it to the controller's
  `MaxPSASize` (HCCPARAMS1; 0 means no streams) and a 32-entry cap,
  and requires at least 4 array entries (stream 0 is reserved, so
  usable tags are `1..count`; the highest tag is reserved for task
  management). Bind configures the pipes with
  `configure_endpoints_streamed` — Primary Stream Context Array,
  per-stream transfer rings/DMA pages/owners, `MaxPStreams` + LSA in
  the Endpoint Context, stream-ID doorbells, exact-TRB completion
  demux — issues SET_INTERFACE to the UAS alternate setting,
  discovers LUNs via REPORT LUNS (UAS has no GET MAX LUN), and
  attaches each LUN over the queued transport. The transport
  (`uas_transport::uas_exchange`) admits commands against tag depth
  with per-LUN fair share, posts status + data TDs on the tag's
  streams before the Command IU, consumes READ/WRITE READY IUs by
  re-posting the status TD, completes from the Sense IU (sense
  parsed, descriptor format synthesised to fixed shape), and
  recovers timeouts/stalls/protocol violations with ABORT TASK,
  escalating to LOGICAL UNIT RESET drain and then transport
  teardown. The whole SCSI command set (READ/WRITE 10/16, FUA,
  SYNCHRONIZE CACHE, INQUIRY, READ CAPACITY, REQUEST SENSE, …)
  funnels through it, and the block adapter skips the BOT
  serialising claim for UAS devices so requests queue. Any UAS bind
  failure before publication drops the pipes, selects the BOT
  alternate setting, and binds BOT; there is no mid-I/O transport
  switch. Detach tears the shared transport down before
  unpublishing. Each LUN, on UAS or BOT, is also a SCSI logical unit
  (`narf_block::scsi_device`) for `/dev/sg*` and `SG_IO`: a command of
  the caller's with the caller's timeout, of 4 KiB at most on UAS and
  120 KiB (1 MiB at SuperSpeed) on BOT, where block I/O waits for its end.
  Fixture-validated against an independent device-side
  model of the IU conversation; real-enclosure validation is
  hardware-gated.
- **Hub** (`hub`): hub class enumeration, multiple-TT detection from the
  Device Descriptor protocol, TT think-time propagation, and downstream
  route addressing so low/full-speed devices behind high-speed hubs are
  visible.
- **UVC 1.5** (`uvc`): UVC descriptor parser and USB 2.0 streaming-alternate
  activation. VC HEADER (bcdUVC,
  clock frequency, controlled VS interfaces), INPUT_TERMINAL with
  the camera-specific extension (objective focal length range,
  controls bitmap), OUTPUT_TERMINAL, PROCESSING_UNIT, VS
  INPUT_HEADER (with the per-format control bitmap list), VS
  FORMAT_UNCOMPRESSED with 16-byte Format-GUIDs (YUY2, NV12), VS
  FRAME_UNCOMPRESSED with both discrete and continuous frame-
  interval forms, VS FORMAT_MJPEG. Bind retains each VideoStreaming alternate's
  endpoint and bandwidth metadata; the negotiation path performs version-aware
  PROBE/COMMIT (`VsProbeCommit::len_for`),
  configures the smallest fitting isochronous alternate (bulk fallback
  when none qualifies, #1243), and issues
  SET_INTERFACE. Its capture task reassembles UVC payloads and delivers complete
  frames to the registered `/dev/video<N>` queue. STREAMOFF/cancellation
  remain follow-ups.
- **UAC1 + UAC2** (`uac`, `uac_card`): USB Audio Class descriptor
  decode for both protocol revisions — v1 AC HEADER, INPUT_TERMINAL,
  OUTPUT_TERMINAL, FEATURE_UNIT (per-channel control bitmaps),
  AS_GENERAL, Type-I FORMAT_TYPE (discrete sample-rate list and
  continuous-range form), and the v2 layouts including the clock
  entity family (CLOCK_SOURCE / SELECTOR / MULTIPLIER). A topology
  walker composes the decoders over a whole configuration. Bind is
  a pure, ordered control-transfer plan executed against the xHCI:
  SET_CONFIGURATION, per-stream SET_INTERFACE alt selection,
  sampling-frequency SET_CUR (v1 endpoint control; v2 clock entity,
  RANGE-resolved), and FeatureUnit GET_MIN/MAX/RES (v2: one RANGE) +
  SET_CUR volume/mute. The volume set is 0 dB, or what the range has
  nearest to it. A device that refuses its rate, volume or mute binds
  all the same; a refused rate is sent again by the first prepare, which
  reports the error. For UAC2, when the resolved clock source is reached
  through a clock selector, bind first reads the selector's current
  pin (GET_CUR on the selector control, §5.2.5.2.1) and switches it
  to the resolved source's pin (SET_CUR, issued only when the pin
  differs; skipped for single-pin selectors and absent controls).
  A UAC1 endpoint is programmed a rate only if a whole CS_ENDPOINT
  descriptor (7 bytes) says that it has the control, or the device is
  one of those that Linux knows to say it wrongly. A UAC2 Feature Unit
  control is used only if both its bits say that it can be programmed. A
  Feature Unit volume whose maximum is not above its minimum is no control: it is
  neither programmed nor surfaced (`__build_feature_ctl`).
  MIXER_UNIT descriptors decode in both revisions (per-input-channel
  × output-channel programmable-gain matrix, MCN-addressed) and
  SELECTOR_UNIT descriptors decode alongside them; the topology walk
  traverses mixer/selector units in both directions, so a Feature
  Unit behind a mixer/selector unit is found and its volume/mute
  controls are programmed like a directly-linked one. The bound device registers as a sound card
  (`narf-drivers-sound`, driver `snd-usb-audio`): PCM leases select
  alts at prepare, program rates, and run a per-stream isochronous
  pump; FeatureUnit volume/mute surface as ALSA controls. Unbind
  unregisters the card and drops the registry entry.
- **CDC** (`cdc`): shared CDC functional-descriptor parser
  (Header / Union / Country / ACM / NCM / ECM subtypes), CDC-Comm
  + CDC-Data class-triple constants. Used by the per-subclass
  drivers below.
- **CDC-ACM** (`cdc_acm` + `cdc_acm_bridge`): Abstract Control Model
  (USB serial) codec and live tty surface. `LineCoding` builder/parser
  (baud + data bits + parity + stop bits), `SET_LINE_CODING` /
  `GET_LINE_CODING` / `SET_CONTROL_LINE_STATE` / `SEND_BREAK`
  setup-packet builders, `SerialState` notification decoder, ACM
  functional-descriptor capability bits. Interface pairing honours the
  Union functional descriptor when one names the Comm interface
  (failing closed on a dangling Union); the bind path configures and
  arms the Comm interface's interrupt-IN notification endpoint, and
  the supervisor pump routes bulk-IN bytes to both the console input
  ring and the device's ttyACM RX ring, drains the ttyACM TX ring
  onto bulk-OUT (peek/skip on completion), and folds SerialState
  reports into the node's modem state. Each bound function publishes
  `/dev/ttyACM<N>` (major 166) through `cdc_acm_bridge` with the tty
  ioctl surface — termios/termios2 (CBAUD table + `BOTHER`, `B0`
  hangup drops DTR/RTS), `TIOCMGET`/`SET`/`BIS`/`BIC` (inputs from
  SerialState: DCD/DSR/RI; PSTN has no CTS), break via native
  `SEND_BREAK` gated on the ACM descriptor's send-break capability,
  `TCFLSH`/`TCXONC`/`FIONREAD`, `TIOCGICOUNT`, winsize — actuating
  through the class requests and committing user-visible state only
  after the device accepts (a STALL surfaces as `EIO` with the
  committed state and the device's cached line coding untouched).
  The live driver retains each bound device's line coding +
  control-line state — the `CdcAcmPort` setters commit to the
  record only on transfer success and surface failures as
  `CdcError::Transfer` — and registers the `cdc-acm` async
  system-PM hook (`cdc_acm::register_pm`, #763): prepare quiesces
  the pump, resume replays `SET_LINE_CODING` →
  `SET_CONTROL_LINE_STATE` per bound device from the saved state
  (bind order) once xHCI is restored. Hub-attached bindings record
  their (hub, port) and join the supervisor's hub-port wake step
  (`resume_suspended_hub_ports`).
- **DFU** (`dfu`): USB Device Firmware Upgrade 1.1 codec.
  Class triple constants for runtime + DFU modes, DFU Functional
  Descriptor parser (handles both 7-byte DFU-1.0 and 9-byte
  DFU-1.1 forms), all 7 class-specific SETUP-packet builders
  (DETACH / DNLOAD / UPLOAD / GETSTATUS / CLRSTATUS / GETSTATE /
  ABORT), 6-byte status-block decoder + DfuState (11 variants)
  / DfuStatusCode (16 variants) enums.
- **CDC-NCM** (`cdc_ncm`): Network Control Model 1.0 codec for
  USB-Ethernet. NTB-16 framing — NTH16 (signature, header length,
  sequence, block length, NDP index) + NDP16 (datagram-pointer
  table with per-datagram offset + length entries). Encoder
  packs N Ethernet datagrams into a single NTB; decoder validates
  signatures + bounds and yields a borrow per datagram.
  NTB-32 is negotiated when the device offers it
  (`SET_NTB_FORMAT` 1; NTH32/NDP32 with 32-bit block lengths
  and datagram pointers, lowercase `ncm0`/`ncm1` NDP
  signatures) and used for TX and RX alike; otherwise the
  driver stays on NTB-16 (`SET_NTB_FORMAT` 0).
  `NCM_NTB_PARAMETERS_STRUCTURE` decoder for the device-reported
  size limits.
- **CDC-ECM** (`cdc_ecm`): Ethernet Control Model 1.2 live driver
  for USB-Ethernet. One raw Ethernet frame per bulk transfer, no
  framing — no NTB wrap, no sequence, no CRC, no
  `GET_NTB_PARAMETERS`, no `GET_NET_ADDRESS` (NCM-only). Bind:
  SET_CONFIGURATION, Data alt-setting activation, bulk-pair (+
  notification endpoint when present) configuration, station
  address from the iMACAddress string descriptor only,
  best-effort `SET_ETHERNET_PACKET_FILTER`, netdev publication
  as `usb-ecm{N}` with per-device TX routing, RX pump (one
  transfer = one frame) + notification pump
  (`NETWORK_CONNECTION` link state, `CONNECTION_SPEED_CHANGE`
  speeds). Detach tombstones the record and unregisters the
  iface, so TX cookies never retarget another device. Shares
  the NCM module's Ethernet Networking descriptor parser, MAC
  string parser, and packet-filter encode — the CDC-common
  layer — and nothing NTB-shaped.

### Out of scope (deferred)
- UAC3 (protocol byte 0x30; descriptor layouts differ again).
- Runtime clock-selector switching after bind (bind now selects the
  pin for the resolved source); mixer gain (MCN) programming at
  bind/prepare.
- Non-QCA Bluetooth vendor firmware protocols (Intel, Realtek, MediaTek,
  Broadcom).
