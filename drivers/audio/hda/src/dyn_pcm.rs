// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dynamic PCM assignment for Intel DP MST (`dyn_pcm_assign`, #3517).
//!
//! Linux `sound/hda/codecs/hdmi`: with `dyn_pcm_assign` an Intel
//! display codec creates `num_pins + dev_num - 1` PCMs and binds a
//! PCM to a (pin, device-entry) pair dynamically
//! (`hdmi_attach_hda_pcm`), so a second MST stream on the same pin
//! (another device entry / CPU transcoder) gets its own PCM, ELD,
//! jack and limits. Static mapping (ATI, non-MST Intel) keeps one
//! PCM per pin: that is exactly the `dev_num == 1` case here, so
//! both shapes share this table and cannot drift.
//!
//! This is the assignment state machine only: allocation-free,
//! compiled in both builds. The runtime wiring (per-(pin, entry)
//! sink state in `hda::intelhdmi`, ELD/jack/controls following the
//! binding) consumes `binding(pcm)`; until it does, `pcm_layout`
//! stays static and no second MST stream is claimed.

/// Upper bound on pins/entries the table tracks (Intel display
/// codecs expose at most 4 pins, `dev_num` at most 4 — see
/// `intelhdmi::dev_num`).
pub const MAX_PINS: usize = 4;
pub const MAX_DEV_NUM: usize = 4;
pub const MAX_PCMS: usize = MAX_PINS + MAX_DEV_NUM - 1;

/// One PCM's current binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcmBinding {
    pub pin: u8,
    /// Device entry on the pin (0 = SST/primary, >0 = MST stream).
    pub dev_entry: u8,
    /// Converter assigned at bind time, if the caller supplied one.
    pub converter: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynPcmError {
    /// Pin or entry outside the codec's geometry.
    BadGeometry,
    /// Every PCM is bound; Linux returns -EBUSY at open.
    Exhausted,
    /// This (pin, entry) already owns a PCM.
    AlreadyBound,
    /// PCM index outside the layout.
    NoSuchPcm,
}

/// The assignment table for one codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynPcmTable {
    num_pins: u8,
    dev_num: u8,
    bindings: [Option<PcmBinding>; MAX_PCMS],
}

impl DynPcmTable {
    /// `None` for geometry outside the tracked bounds or zero.
    pub const fn new(num_pins: u8, dev_num: u8) -> Option<Self> {
        if num_pins == 0
            || dev_num == 0
            || num_pins as usize > MAX_PINS
            || dev_num as usize > MAX_DEV_NUM
        {
            return None;
        }
        Some(Self {
            num_pins,
            dev_num,
            bindings: [None; MAX_PCMS],
        })
    }

    /// PCM count Linux creates: `num_pins + dev_num - 1`.
    pub const fn pcm_count(&self) -> usize {
        self.num_pins as usize + self.dev_num as usize - 1
    }

    pub const fn is_dynamic(&self) -> bool {
        self.dev_num > 1
    }

    /// Bind a free PCM to (pin, dev_entry) at open/prepare.
    /// Static codecs (`dev_num == 1`) bind pin i to PCM i only,
    /// preserving the atihdmi layout exactly.
    pub fn bind(
        &mut self,
        pin: u8,
        dev_entry: u8,
        converter: Option<u8>,
    ) -> Result<usize, DynPcmError> {
        if pin >= self.num_pins || dev_entry >= self.dev_num {
            return Err(DynPcmError::BadGeometry);
        }
        if self.pcm_for(pin, dev_entry).is_some() {
            return Err(DynPcmError::AlreadyBound);
        }
        if !self.is_dynamic() {
            let pcm = pin as usize;
            if self.bindings[pcm].is_some() {
                return Err(DynPcmError::Exhausted);
            }
            self.bindings[pcm] = Some(PcmBinding {
                pin,
                dev_entry,
                converter,
            });
            return Ok(pcm);
        }
        // Prefer the PCM whose index matches the pin (the common
        // SST case keeps its historical numbering), then any free.
        let preferred = pin as usize;
        let order = core::iter::once(preferred).chain(0..self.pcm_count());
        for pcm in order {
            if self.bindings[pcm].is_none() {
                self.bindings[pcm] = Some(PcmBinding {
                    pin,
                    dev_entry,
                    converter,
                });
                return Ok(pcm);
            }
        }
        Err(DynPcmError::Exhausted)
    }

    /// Release a PCM at close; the slot is reusable immediately.
    pub fn unbind(&mut self, pcm: usize) -> Result<PcmBinding, DynPcmError> {
        if pcm >= self.pcm_count() {
            return Err(DynPcmError::NoSuchPcm);
        }
        self.bindings[pcm].take().ok_or(DynPcmError::NoSuchPcm)
    }

    /// Disconnect: drop every binding on a pin (all its MST
    /// entries), returning how many PCMs were freed.
    pub fn disconnect_pin(&mut self, pin: u8) -> usize {
        let mut freed = 0;
        for slot in &mut self.bindings {
            if slot.is_some_and(|b| b.pin == pin) {
                *slot = None;
                freed += 1;
            }
        }
        freed
    }

    pub fn binding(&self, pcm: usize) -> Option<PcmBinding> {
        self.bindings.get(pcm).copied().flatten()
    }

    /// The PCM serving (pin, dev_entry) — ELD/jack/limits/controls
    /// for a stream resolve through this, never through pin index.
    pub fn pcm_for(&self, pin: u8, dev_entry: u8) -> Option<usize> {
        self.bindings
            .iter()
            .position(|b| b.is_some_and(|b| b.pin == pin && b.dev_entry == dev_entry))
    }

    pub fn bound_count(&self) -> usize {
        self.bindings.iter().filter(|b| b.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_mst_streams_one_pin_get_distinct_pcms() {
        // TGL-class: 3 pins, dev_num 4 -> 6 PCMs.
        let mut t = DynPcmTable::new(3, 4).unwrap();
        assert_eq!(t.pcm_count(), 6);
        let a = t.bind(1, 0, Some(2)).unwrap();
        let b = t.bind(1, 1, Some(3)).unwrap();
        assert_ne!(a, b);
        assert_eq!(t.pcm_for(1, 0), Some(a));
        assert_eq!(t.pcm_for(1, 1), Some(b));
        assert_eq!(t.binding(b).unwrap().converter, Some(3));
        assert_eq!(t.bind(1, 1, None), Err(DynPcmError::AlreadyBound));
    }

    #[test]
    fn exhaustion_reuse_and_disconnect() {
        let mut t = DynPcmTable::new(2, 2).unwrap(); // 3 PCMs
        let a = t.bind(0, 0, None).unwrap();
        t.bind(0, 1, None).unwrap();
        t.bind(1, 0, None).unwrap();
        assert_eq!(t.bind(1, 1, None), Err(DynPcmError::Exhausted));
        t.unbind(a).unwrap();
        assert!(t.bind(1, 1, None).is_ok());
        assert_eq!(t.disconnect_pin(0), 1);
        assert_eq!(t.bound_count(), 2);
        assert_eq!(t.unbind(99), Err(DynPcmError::NoSuchPcm));
    }

    #[test]
    fn static_mapping_preserved() {
        let mut t = DynPcmTable::new(3, 1).unwrap();
        assert!(!t.is_dynamic());
        assert_eq!(t.pcm_count(), 3);
        assert_eq!(t.bind(2, 0, None), Ok(2));
        assert_eq!(t.bind(0, 1, None), Err(DynPcmError::BadGeometry));
        assert!(DynPcmTable::new(0, 4).is_none());
        assert!(DynPcmTable::new(3, 0).is_none());
    }
}

/// Per-(pin, device-entry) sink state (#3517 runtime wiring):
/// ELD presence, jack state and converter limits follow the
/// binding, not the pin index. A second MST stream on one pin
/// carries its own sink; disconnecting a pin clears every
/// entry on it and frees their PCMs through the table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SinkState {
    pub eld_present: bool,
    pub jack_plugged: bool,
    pub max_channels: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynPcmSinks {
    pub table: DynPcmTable,
    sinks: [[SinkState; MAX_DEV_NUM]; MAX_PINS],
}

impl DynPcmSinks {
    pub const fn new(num_pins: u8, dev_num: u8) -> Option<Self> {
        match DynPcmTable::new(num_pins, dev_num) {
            Some(table) => Some(Self {
                table,
                sinks: [[SinkState {
                    eld_present: false,
                    jack_plugged: false,
                    max_channels: 0,
                }; MAX_DEV_NUM]; MAX_PINS],
            }),
            None => None,
        }
    }
    /// Open: bind a PCM and record the entry's sink state.
    pub fn open(
        &mut self,
        pin: u8,
        dev_entry: u8,
        converter: Option<u8>,
        sink: SinkState,
    ) -> Result<usize, DynPcmError> {
        let pcm = self.table.bind(pin, dev_entry, converter)?;
        self.sinks[pin as usize][dev_entry as usize] = sink;
        Ok(pcm)
    }
    /// Sink state for a bound PCM, resolved through its binding.
    pub fn sink_for_pcm(&self, pcm: usize) -> Option<SinkState> {
        let b = self.table.binding(pcm)?;
        Some(self.sinks[b.pin as usize][b.dev_entry as usize])
    }
    /// Close: free the PCM; the sink slot is reusable at once.
    pub fn close(&mut self, pcm: usize) -> Result<PcmBinding, DynPcmError> {
        let b = self.table.unbind(pcm)?;
        self.sinks[b.pin as usize][b.dev_entry as usize] = SinkState::default();
        Ok(b)
    }
    /// Disconnect: every entry on the pin loses PCM and sink.
    pub fn disconnect_pin(&mut self, pin: u8) -> usize {
        if (pin as usize) < MAX_PINS {
            self.sinks[pin as usize] = [SinkState::default(); MAX_DEV_NUM];
        }
        self.table.disconnect_pin(pin)
    }
}

#[cfg(test)]
mod dyn_pcm_sink_tests {
    use super::*;
    #[test]
    fn second_mst_stream_has_own_sink() {
        let mut s = DynPcmSinks::new(3, 4).unwrap();
        let a = s
            .open(
                1,
                0,
                Some(2),
                SinkState {
                    eld_present: true,
                    jack_plugged: true,
                    max_channels: 2,
                },
            )
            .unwrap();
        let b = s
            .open(
                1,
                1,
                Some(3),
                SinkState {
                    eld_present: true,
                    jack_plugged: true,
                    max_channels: 8,
                },
            )
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(s.sink_for_pcm(a).unwrap().max_channels, 2);
        assert_eq!(s.sink_for_pcm(b).unwrap().max_channels, 8);
        assert_eq!(s.disconnect_pin(1), 2);
        assert!(s.sink_for_pcm(a).is_none());
    }
}
