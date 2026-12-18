// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use alloc::vec::Vec;
#[cfg(feature = "kernel")]
use narf_lib::sync::IrqSafeSpinLock;

// The regulatory *rules* (domains, rules, WMM limits, 6 GHz power types) are
// pure data. The database that holds the active domain and the policy that
// loads the signed regdb are kernel state, behind `kernel`.
/// Shared DFS CAC/NOP channel state (#4071 sequence (b)): pure
/// logic, like the rules themselves; family wiring consumes it.
#[path = "reg/dfs.rs"]
pub mod dfs;
#[cfg(feature = "kernel")]
#[path = "reg/linux.rs"]
pub(crate) mod linux;
#[cfg(feature = "kernel")]
#[path = "reg/policy.rs"]
pub mod policy;
#[path = "reg/witness.rs"]
pub mod witness;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegulatoryDomain {
    pub country_code: [u8; 2],
    pub rules: Vec<RegRule>,
}

impl RegulatoryDomain {
    /// cfg80211 `freq_reg_info`: the rule covering `mhz`, if any.
    pub fn rule_for(&self, mhz: u32) -> Option<&RegRule> {
        self.rules.iter().find(|rule| rule.covers_mhz(mhz))
    }
    /// The WMM floor (`reg_query_regdb_wmm`) for a channel at `mhz`.
    pub fn wmm_rule_for(&self, mhz: u32) -> Option<WmmRule> {
        self.rule_for(mhz).and_then(RegRule::wmm_rule)
    }
    /// cfg80211 `reg_get_max_bandwidth` as `handle_channel` applies it
    /// (net/wireless/reg.c): the usable bandwidth of `rules[index]` in MHz.
    /// Under AUTO_BW it is the span of the run of rules adjacent to it in
    /// policy order (`reg_get_max_bandwidth_from_range`: a neighbour joins
    /// while its range touches or overlaps the run), otherwise the rule's
    /// own maximum. NO_160MHZ caps either at 80 MHz. Zero for a bad index.
    pub fn max_bandwidth(&self, index: usize) -> u32 {
        let Some(rule) = self.rules.get(index) else {
            return 0;
        };
        let mut bandwidth = if rule.flags.contains(RegFlags::AUTO_BW) {
            let mut start = rule.freq_start_mhz;
            for r in self.rules[..index].iter().rev() {
                if r.freq_end_mhz < start {
                    break;
                }
                start = r.freq_start_mhz;
            }
            let mut end = rule.freq_end_mhz;
            for r in &self.rules[index + 1..] {
                if r.freq_start_mhz > end {
                    break;
                }
                end = r.freq_end_mhz;
            }
            end.saturating_sub(start)
        } else {
            rule.max_bandwidth_mhz
        };
        if rule.flags.contains(RegFlags::NO_160MHZ) {
            bandwidth = bandwidth.min(80);
        }
        bandwidth
    }
    /// True when the rules cover `low..high` with no gap: the union of the
    /// rule ranges contains the whole span, so adjacent rules sharing an
    /// edge (5170-5250, 5250-5330) cover 5170..5330 and a span reaching
    /// past the last rule, or across a gap between rules, does not.
    /// cfg80211 `cfg80211_chandef_usable` requires every constituent
    /// channel to be covered before bandwidth or flags are considered.
    pub fn covers_span(&self, low: u32, high: u32) -> bool {
        if low >= high {
            return false;
        }
        let mut covered = low;
        while covered < high {
            let next = self
                .rules
                .iter()
                .filter(|r| r.freq_start_mhz <= covered && covered < r.freq_end_mhz)
                .map(|r| r.freq_end_mhz)
                .max();
            match next {
                Some(end) => covered = end,
                None => return false,
            }
        }
        true
    }
    /// cfg80211 `regdom_intersect` (#4072): the domain that obeys
    /// both `self` (the global/user/country domain) and `other`
    /// (a driver's factory EEPROM/NVM domain). Every overlapping
    /// rule pair contributes their intersection — frequency range
    /// narrowed to the overlap, bandwidth and power the lesser,
    /// restriction flags the union, DFS CAC the longer — so a
    /// factory domain narrower than the country domain can only
    /// ever restrict, never widen. Non-overlapping spectrum drops
    /// out. The result keeps `self`'s country code: it is the
    /// global domain as this device may use it.
    pub fn intersect(&self, other: &RegulatoryDomain) -> RegulatoryDomain {
        let mut rules = Vec::new();
        for a in &self.rules {
            for b in &other.rules {
                let start = a.freq_start_mhz.max(b.freq_start_mhz);
                let end = a.freq_end_mhz.min(b.freq_end_mhz);
                if start >= end {
                    continue;
                }
                rules.push(RegRule {
                    freq_start_mhz: start,
                    freq_end_mhz: end,
                    max_bandwidth_mhz: a.max_bandwidth_mhz.min(b.max_bandwidth_mhz),
                    max_power_dbm: a.max_power_dbm.min(b.max_power_dbm),
                    flags: a.flags | b.flags,
                    dfs_cac_ms: a.dfs_cac_ms.max(b.dfs_cac_ms),
                });
            }
        }
        rules.sort_by_key(|r| (r.freq_start_mhz, r.freq_end_mhz));
        RegulatoryDomain {
            country_code: self.country_code,
            rules,
        }
    }
    /// cfg80211 `cfg80211_chandef_usable` bandwidth test for a block of
    /// `width` MHz occupying `low..high`: the span must be covered
    /// (`covers_span`) and every rule overlapping the block must allow
    /// `width` (`max_bandwidth`), so a 160 MHz channel crosses a rule
    /// boundary only through AUTO_BW on both sides. Every other
    /// restriction remains the caller's to check.
    pub fn allows_bandwidth(&self, low: u32, high: u32, width: u32) -> bool {
        self.covers_span(low, high)
            && self
                .rules
                .iter()
                .enumerate()
                .filter(|(_, r)| r.freq_start_mhz < high && low < r.freq_end_mhz)
                .all(|(i, _)| self.max_bandwidth(i) >= width)
    }
    /// Rules overlapping `low..high`, in policy order. The span
    /// admission tests below judge every one of them: a wide
    /// channel is only as permitted as its most restrictive
    /// constituent rule (cfg80211 `cfg80211_chandef_usable`
    /// iterates every constituent channel the same way).
    pub fn rules_overlapping(&self, low: u32, high: u32) -> Vec<&RegRule> {
        self.rules
            .iter()
            .filter(|r| r.freq_start_mhz < high && low < r.freq_end_mhz)
            .collect()
    }
    /// Whether any rule overlapping `low..high` is a DFS rule:
    /// the span then needs CAC before AP/host TX (#4071).
    pub fn span_is_dfs(&self, low: u32, high: u32) -> bool {
        self.rules_overlapping(low, high)
            .iter()
            .any(|r| r.flags.contains(RegFlags::DFS))
    }
    /// The CAC a span must run: the longest `dfs_cac_ms` of its
    /// overlapping rules, raised to the shared floor (ETSI
    /// weather band 5590-5650 MHz under an ETSI rule). `None`
    /// when no overlapping rule is DFS — no CAC is owed.
    pub fn span_cac_ms(&self, low: u32, high: u32) -> Option<u32> {
        let rules = self.rules_overlapping(low, high);
        if !rules.iter().any(|r| r.flags.contains(RegFlags::DFS)) {
            return None;
        }
        let stated = rules.iter().map(|r| r.dfs_cac_ms).max().unwrap_or(0);
        let weather =
            low < 5650 && 5590 < high && rules.iter().any(|r| r.flags.contains(RegFlags::WMM_ETSI));
        Some(dfs::cac_timeout_ms(stated, weather))
    }
    /// 6 GHz span admission (#4073): the whole `low..high` block
    /// of `width` MHz under AP power type `power`, judged against
    /// every overlapping rule — not only the primary rule, which
    /// is the gap the audit named. Bandwidth goes through
    /// `allows_bandwidth` (AUTO_BW span test, NO_160MHZ cap);
    /// power type through each rule's NO_6GHZ_AFC_CLIENT /
    /// NO_6GHZ_VLP_CLIENT flags and the shared TPE admission
    /// (standard power additionally needs an AFC authorization
    /// the caller holds — this code never mints one). Returns
    /// the binding EIRP cap in centi-dBm: the lesser of the
    /// PSD-derived cap (`psd_centidbm_per_mhz`, from the AP TPE
    /// element when present) and the most restrictive rule's
    /// flat EIRP. `None` refuses the span.
    pub fn admit_6ghz_span(
        &self,
        low: u32,
        high: u32,
        width: u32,
        power: PowerType6Ghz,
        afc_authorized: bool,
        psd_centidbm_per_mhz: Option<i32>,
    ) -> Option<i32> {
        if low < 5925 || high > 7125 || !self.allows_bandwidth(low, high, width) {
            return None;
        }
        let rules = self.rules_overlapping(low, high);
        if rules.is_empty() || !rules.iter().all(|r| r.allows_6ghz_client(power)) {
            return None;
        }
        let facts = crate::tpe::Admission {
            power_type: match power {
                PowerType6Ghz::Lpi => crate::tpe::PowerType::Lpi,
                PowerType6Ghz::Sp => crate::tpe::PowerType::Standard,
                PowerType6Ghz::Vlp => crate::tpe::PowerType::Vlp,
            },
            no_afc: rules
                .iter()
                .any(|r| r.flags.contains(RegFlags::NO_6GHZ_AFC_CLIENT)),
            no_vlp_client: rules
                .iter()
                .any(|r| r.flags.contains(RegFlags::NO_6GHZ_VLP_CLIENT)),
            is_client: true,
            afc_authorized,
        };
        if !crate::tpe::admit(&facts) {
            return None;
        }
        let flat = rules
            .iter()
            .map(|r| i32::from(r.max_power_dbm) * 100)
            .min()?;
        crate::tpe::binding_cap_centidbm(psd_centidbm_per_mhz, Some(flat), width)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegRule {
    pub freq_start_mhz: u32,
    pub freq_end_mhz: u32,
    pub max_bandwidth_mhz: u32,
    pub max_power_dbm: i8,
    pub flags: RegFlags,
    /// cfg80211 `ieee80211_reg_rule.dfs_cac_ms`: the DFS Channel
    /// Availability Check time this rule requires, in milliseconds
    /// (wireless-regdb carries it in seconds; Linux `fwdb` decode
    /// multiplies by 1000). Zero means the database stated none —
    /// the channel CAC floor (60 s, ETSI weather band 600 s) is
    /// the shared DFS state's to apply, not this field's.
    pub dfs_cac_ms: u32,
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RegFlags: u32 {
        const DFS        = 1 << 0;
        const INDOOR_ONLY = 1 << 1;
        const NO_P2P     = 1 << 2;
        /// Receive/passive discovery only until a driver proves a supported
        /// relaxation; no active probes or host-initiated station TX.
        const NO_IR      = 1 << 3;
        /// cfg80211 `NL80211_RRF_NO_6GHZ_VLP_CLIENT`: a client may not
        /// connect to a 6 GHz Very Low Power AP under this rule.
        const NO_6GHZ_VLP_CLIENT = 1 << 4;
        /// cfg80211 `NL80211_RRF_NO_6GHZ_AFC_CLIENT`: a client may not
        /// connect to a 6 GHz Standard Power (AFC) AP under this rule.
        const NO_6GHZ_AFC_CLIENT = 1 << 5;
        /// The rule carries wireless-regdb's `wmmrule=ETSI` (ETSI EN 301 893
        /// channel-access limits): `RegRule::wmm_rule()`.
        const WMM_ETSI = 1 << 6;
        /// The trusted deployment policy asserts that this installation is
        /// indoors. Valid only alongside INDOOR_ONLY; parsing alone does not
        /// authenticate the assertion. Drivers must retain current-policy
        /// checks and every other factory, power and bandwidth restriction.
        const DEPLOYMENT_INDOOR = 1 << 7;
        /// cfg80211 `NL80211_RRF_AUTO_BW` (wireless-regdb `AUTO-BW`,
        /// `FWDB_FLAG_AUTO_BW`): the rule's usable bandwidth is the span of
        /// the run of adjacent rules it belongs to, so a wide channel may
        /// cross a rule boundary (`RegulatoryDomain::max_bandwidth`).
        /// NRGD second flag byte, bit0.
        const AUTO_BW = 1 << 8;
        /// cfg80211 `NL80211_RRF_NO_160MHZ`: no 160 MHz (or 80+80) channel
        /// may occupy this rule, whatever its bandwidth or AUTO_BW run.
        /// NRGD second flag byte, bit1.
        const NO_160MHZ = 1 << 9;
    }
}

/// cfg80211 `struct ieee80211_wmm_ac`: the regulatory floor for one access
/// category. `cot_us` is the Channel Occupancy Time limit in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WmmAcRule {
    pub cw_min: u16,
    pub cw_max: u16,
    pub cot_us: u16,
    pub aifsn: u8,
}

/// cfg80211 `struct ieee80211_wmm_rule`, indexed by access category in
/// mac80211 order: 0 = VO, 1 = VI, 2 = BE, 3 = BK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WmmRule {
    pub client: [WmmAcRule; 4],
    pub ap: [WmmAcRule; 4],
}

const fn wmm_ac(cw_min: u16, cw_max: u16, aifsn: u8, cot_ms: u16) -> WmmAcRule {
    WmmAcRule {
        cw_min,
        cw_max,
        cot_us: cot_ms * 1000,
        aifsn,
    }
}

impl WmmRule {
    /// wireless-regdb `db.txt` `wmmrule ETSI` (ETSI EN 301 893), the only
    /// WMM rule the regulatory database defines.
    pub const ETSI: Self = Self {
        client: [
            wmm_ac(3, 7, 2, 2),
            wmm_ac(7, 15, 2, 4),
            wmm_ac(15, 1023, 3, 6),
            wmm_ac(15, 1023, 7, 6),
        ],
        ap: [
            wmm_ac(3, 7, 1, 2),
            wmm_ac(7, 15, 1, 4),
            wmm_ac(15, 63, 3, 6),
            wmm_ac(15, 1023, 7, 6),
        ],
    };

    /// mac80211 `ieee80211_regulatory_limit_wmm_params` for access category
    /// `ac` (0 = VO .. 3 = BK): raise CWmin, CWmax and AIFSN to the rule's
    /// floor and cap the TXOP limit (32 us units) at its COT. `ap` selects
    /// the AP table. An out-of-range category leaves `params` unchanged.
    pub fn limit(&self, ac: usize, ap: bool, params: crate::wmm::Ac) -> crate::wmm::Ac {
        let table = if ap { &self.ap } else { &self.client };
        let Some(rule) = table.get(ac) else {
            return params;
        };
        // CW = 2^ECW - 1.
        let ecw = |cw: u16| (u16::BITS - cw.leading_zeros()) as u8;
        let ecw_min = params.ecw_min.max(ecw(rule.cw_min));
        crate::wmm::Ac {
            aifsn: params.aifsn.max(rule.aifsn),
            ecw_min,
            ecw_max: params.ecw_max.max(ecw(rule.cw_max)).max(ecw_min),
            txop: params.txop.min(rule.cot_us / 32),
            admission_control: params.admission_control,
        }
    }

    /// `limit` over a parsed `wmm::Parameters` (canonical ACI order BE, BK,
    /// VI, VO), the form drivers program from.
    pub fn limit_parameters(
        &self,
        ap: bool,
        params: crate::wmm::Parameters,
    ) -> crate::wmm::Parameters {
        let mut out = params;
        // ACI -> mac80211 AC index (VO = 0, VI = 1, BE = 2, BK = 3).
        for (aci, ac) in [2usize, 3, 1, 0].into_iter().enumerate() {
            out.ac[aci] = self.limit(ac, ap, params.ac[aci]);
        }
        out
    }
}

/// 6 GHz AP regulatory power type (`enum ieee80211_ap_reg_power`): Low
/// Power Indoor, Standard Power (AFC-controlled) or Very Low Power.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerType6Ghz {
    Lpi,
    Sp,
    Vlp,
}

impl RegRule {
    /// True when `mhz` lies inside `[freq_start_mhz, freq_end_mhz]`.
    pub fn covers_mhz(&self, mhz: u32) -> bool {
        (self.freq_start_mhz..=self.freq_end_mhz).contains(&mhz)
    }
    /// `NO_6GHZ_AFC_CLIENT`: also selects LPI for an Indoor SP AP
    /// (`cfg80211_6ghz_power_type`).
    pub fn no_6ghz_afc_client(&self) -> bool {
        self.flags.contains(RegFlags::NO_6GHZ_AFC_CLIENT)
    }
    /// cfg80211 `cfg80211_6ghz_power_type_valid`: whether a station may
    /// associate with a 6 GHz AP of `power` under this rule. LPI is always
    /// permitted by the rule itself (INDOOR_ONLY still applies).
    /// cfg80211 `ieee80211_reg_rule.wmm_rule` when `has_wmm`: the WMM
    /// channel-access floor a driver applies to every EDCA parameter set it
    /// programs on a channel this rule covers (`WmmRule::limit`).
    pub fn wmm_rule(&self) -> Option<WmmRule> {
        self.flags
            .contains(RegFlags::WMM_ETSI)
            .then_some(WmmRule::ETSI)
    }
    pub fn allows_6ghz_client(&self, power: PowerType6Ghz) -> bool {
        match power {
            PowerType6Ghz::Lpi => true,
            PowerType6Ghz::Sp => !self.flags.contains(RegFlags::NO_6GHZ_AFC_CLIENT),
            PowerType6Ghz::Vlp => !self.flags.contains(RegFlags::NO_6GHZ_VLP_CLIENT),
        }
    }
}

/// Decode a deployment-selected regulatory policy. Callers must authenticate
/// the enclosing blob before installing it; parsing does not establish trust.
/// NRGD: magic[4], version:u16, country[2], count:u16, reserved:u16,
/// followed by fixed-size rules, all integers little-endian. A v1 rule
/// is 16 bytes (start/end/bandwidth:u32, power:i8, flags:u8, flags2:u8,
/// reserved:u8) and carries no CAC (`dfs_cac_ms` decodes as 0); a v2
/// rule appends `dfs_cac_ms:u32` for 20 bytes. flags2 carries
/// `RegFlags` bits 8.. (AUTO_BW, NO_160MHZ); unknown bits reject. The
/// encoder (`regdomain_record`) still emits v1 while every rule's CAC
/// is zero, so a v1-only module consumer keeps working until a domain
/// actually carries a CAC — then it fails closed on the version
/// instead of silently dropping the timeout.
pub fn parse_policy(bytes: &[u8]) -> Result<RegulatoryDomain, &'static str> {
    parse_nrgd(bytes, false)
}

/// Decode an NRGD record of an installed domain, as the
/// `narf_wireless_regdomain` module export copies it out. The layout and
/// rule checks are [`parse_policy`]'s; the one difference is that the world
/// domain's country `"00"` is accepted, since the database holds it until a
/// policy is installed. A deployment policy can never select it.
pub fn parse_domain_record(bytes: &[u8]) -> Result<RegulatoryDomain, &'static str> {
    parse_nrgd(bytes, true)
}

fn parse_nrgd(bytes: &[u8], allow_world: bool) -> Result<RegulatoryDomain, &'static str> {
    let country_ok = |c: &[u8]| c.iter().all(u8::is_ascii_uppercase) || (allow_world && c == b"00");
    let rule_len = match bytes.get(4..6) {
        Some([1, 0]) => 16,
        Some([2, 0]) => 20,
        _ => return Err("invalid regulatory policy header"),
    };
    if bytes.len() < 12
        || &bytes[..4] != b"NRGD"
        || bytes[10..12] != [0; 2]
        || !country_ok(&bytes[6..8])
    {
        return Err("invalid regulatory policy header");
    }
    let count = u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize;
    if count == 0 || count > 64 || bytes.len() != 12 + count * rule_len {
        return Err("invalid regulatory rule count");
    }
    let mut rules = Vec::new();
    for raw in bytes[12..].chunks_exact(rule_len) {
        let start = u32::from_le_bytes(raw[..4].try_into().unwrap());
        let end = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let bandwidth = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let flags = RegFlags::from_bits(u32::from(raw[13]) | u32::from(raw[14]) << 8)
            .ok_or("unknown regulatory flags")?;
        if flags.contains(RegFlags::DEPLOYMENT_INDOOR) && !flags.contains(RegFlags::INDOOR_ONLY) {
            return Err("indoor installation fact without indoor-only rule");
        }
        if start < 2000
            || end > 71000
            || end <= start
            || bandwidth == 0
            || bandwidth > end - start
            || raw[15] != 0
        {
            return Err("invalid regulatory rule");
        }
        rules.push(RegRule {
            freq_start_mhz: start,
            freq_end_mhz: end,
            max_bandwidth_mhz: bandwidth,
            max_power_dbm: raw[12] as i8,
            flags,
            dfs_cac_ms: if rule_len == 20 {
                u32::from_le_bytes(raw[16..20].try_into().unwrap())
            } else {
                0
            },
        });
    }
    Ok(RegulatoryDomain {
        country_code: bytes[6..8].try_into().unwrap(),
        rules,
    })
}

#[cfg(feature = "kernel")]
pub mod db {
    use super::*;
    use alloc::sync::Arc;

    /// Immutable snapshots permit cheap policy-change observation without
    /// cloning the rule vector on each packet/progress poll. Installing a
    /// domain still requires trusted caller authority, as with set_domain.
    pub struct Database {
        pub(super) state: IrqSafeSpinLock<State>,
    }
    pub(super) struct State {
        pub(super) domain: Option<Arc<RegulatoryDomain>>,
        pub(super) revision: u64,
        source: Source,
        /// Who selected the current Linux-database country
        /// (`enum nl80211_reg_initiator` of cfg80211's last request).
        pub(super) hint: Hint,
        /// Factory domain from `regulatory_hint_driver` (#4072),
        /// already intersected with the global domain. Kept apart
        /// from `domain`: a driver hint restricts this device, it
        /// never replaces the global country for other wiphys.
        driver_domain: Option<Arc<RegulatoryDomain>>,
        /// Per-wiphy self-managed domains (`REGULATORY_WIPHY_
        /// SELF_MANAGED`), keyed by the caller's wiphy key.
        self_managed: Vec<(u64, RegulatoryDomain)>,
        /// Shared DFS CAC/NOP state (#4071 sequence (b) wired):
        /// one table for the global domain, reset whenever the
        /// domain changes so a CAC completed under one country
        /// never authorises TX under another.
        dfs: dfs::DfsTable,
    }
    /// The initiator of the current Linux-database country.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Hint {
        /// The boot-time world/staged domain (`NL80211_REGDOM_SET_BY_CORE`).
        Core,
        /// `iw reg set` / NL80211_CMD_REQ_SET_REG (`..._SET_BY_USER`).
        User,
        /// The associated AP's Country element (`..._SET_BY_COUNTRY_IE`);
        /// `previous` is the country restored when the station disconnects.
        CountryIe { previous: [u8; 2] },
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Source {
        Caller,
        Deployment,
        Linux(u8),
    }
    impl Default for Database {
        fn default() -> Self {
            Self::new()
        }
    }
    impl Database {
        pub const fn new() -> Self {
            Self {
                state: IrqSafeSpinLock::new(State {
                    domain: None,
                    revision: 0,
                    source: Source::Caller,
                    hint: Hint::Core,
                    driver_domain: None,
                    self_managed: Vec::new(),
                    dfs: dfs::DfsTable::new(),
                }),
            }
        }
        pub fn install(&self, domain: RegulatoryDomain) {
            let domain = Arc::new(domain);
            let retired = {
                let mut state = self.state.lock();
                state.revision = state.revision.saturating_add(1);
                state.source = Source::Caller;
                state.hint = Hint::Core;
                state.driver_domain = None;
                state.self_managed.clear();
                state.dfs = dfs::DfsTable::new();
                state.domain.replace(domain)
            };
            // Free the retired rule storage outside the IRQ-safe DB lock.
            drop(retired);
        }
        pub fn clear(&self) {
            let retired = {
                let mut state = self.state.lock();
                state.revision = state.revision.saturating_add(1);
                state.source = Source::Caller;
                state.hint = Hint::Core;
                state.driver_domain = None;
                state.self_managed.clear();
                state.dfs = dfs::DfsTable::new();
                state.domain.take()
            };
            drop(retired);
        }
        pub fn snapshot(&self) -> Option<Arc<RegulatoryDomain>> {
            self.state.lock().domain.clone()
        }
    }
    static ACTIVE_DOMAIN: Database = Database::new();

    pub fn set_domain(domain: RegulatoryDomain) {
        ACTIVE_DOMAIN.install(domain);
    }

    /// Retire the shared installation. Live consumers must close admission
    /// on absence; a previously issued immutable snapshot is not current proof.
    pub fn clear_domain() {
        ACTIVE_DOMAIN.clear();
    }

    pub fn snapshot() -> Option<Arc<RegulatoryDomain>> {
        ACTIVE_DOMAIN.snapshot()
    }

    pub fn get_domain() -> Option<RegulatoryDomain> {
        snapshot().map(|domain| domain.as_ref().clone())
    }

    /// Use the caller-installed domain, or bootstrap the staged signed policy
    /// when no domain exists. No device or other driver must have run first.
    pub fn ensure_domain() -> Result<RegulatoryDomain, policy::Error> {
        ensure_snapshot().map(|domain| domain.as_ref().clone())
    }

    pub fn ensure_snapshot() -> Result<Arc<RegulatoryDomain>, policy::Error> {
        ensure_source_with(&ACTIVE_DOMAIN, policy::load_bootstrap)
    }

    pub(crate) fn ensure_with_info() -> Result<(Arc<RegulatoryDomain>, u8), policy::Error> {
        ensure_snapshot()?;
        let state = ACTIVE_DOMAIN.state.lock();
        let domain = state.domain.clone().ok_or(policy::Error::Authority)?;
        let dfs = match state.source {
            Source::Linux(dfs) => dfs,
            _ => 0,
        };
        Ok((domain, dfs))
    }

    /// Country hints may replace only the Linux database installation. A
    /// signed deployment override or trusted caller policy keeps its bounds.
    pub(crate) fn select_linux_country(alpha2: [u8; 2]) -> Result<(), policy::Error> {
        ensure_snapshot()?;
        select_linux_with(&ACTIVE_DOMAIN, || {
            super::linux::country(narf_firmware::linux_regulatory_database(), alpha2)
                .map_err(policy::Error::Format)
        })
    }

    /// The installation's revision: it moves with every domain change, so
    /// a driver that programmed its firmware from one revision can tell
    /// that the policy changed (cfg80211's `reg_notifier`).
    pub fn revision() -> u64 {
        ACTIVE_DOMAIN.state.lock().revision
    }

    /// The current initiator and, for a Linux-database country, its alpha2.
    pub fn hint() -> (Hint, Option<[u8; 2]>) {
        let state = ACTIVE_DOMAIN.state.lock();
        let alpha2 = matches!(state.source, Source::Linux(_))
            .then(|| state.domain.as_ref().map(|d| d.country_code))
            .flatten();
        (state.hint, alpha2)
    }

    /// cfg80211 `regulatory_hint_country_ie` on association: the AP's
    /// Country element selects its country's Linux-database rules, unless
    /// the user chose a country (that request stays authoritative) or the
    /// installation is a signed deployment / caller policy. Returns whether
    /// the country changed.
    pub fn hint_country_ie(alpha2: [u8; 2]) -> Result<bool, policy::Error> {
        hint_country_ie_with(&ACTIVE_DOMAIN, alpha2, |alpha2| {
            super::linux::country(narf_firmware::linux_regulatory_database(), alpha2)
                .map_err(policy::Error::Format)
        })
    }

    pub(super) fn hint_country_ie_with(
        database: &Database,
        alpha2: [u8; 2],
        load: impl FnOnce([u8; 2]) -> Result<(RegulatoryDomain, u8), policy::Error>,
    ) -> Result<bool, policy::Error> {
        // `regulatory_hint_country_ie`: "00" is the world, "99"/"98" are
        // custom/intersected markers, never a country.
        if !super::linux::valid_alpha2(alpha2) || matches!(&alpha2, b"00" | b"99" | b"98") {
            return Ok(false);
        }
        let previous = {
            let state = database.state.lock();
            let Some(domain) = state.domain.as_ref() else {
                return Ok(false);
            };
            if !matches!(state.source, Source::Linux(_))
                || state.hint == Hint::User
                || domain.country_code == alpha2
            {
                return Ok(false);
            }
            match state.hint {
                Hint::CountryIe { previous } => previous,
                _ => domain.country_code,
            }
        };
        select_linux_hinted(database, || load(alpha2), Hint::CountryIe { previous })?;
        Ok(true)
    }

    /// cfg80211 `regulatory_hint_disconnect` -> `restore_regulatory_settings`:
    /// a country taken from an AP's Country element does not outlive the
    /// connection. Returns whether the country changed.
    pub fn restore_after_disconnect() -> Result<bool, policy::Error> {
        restore_after_disconnect_with(&ACTIVE_DOMAIN, |alpha2| {
            super::linux::country(narf_firmware::linux_regulatory_database(), alpha2)
                .map_err(policy::Error::Format)
        })
    }

    /// cfg80211 `regulatory_hint_driver` (#4072): a family's
    /// factory EEPROM/NVM domain intersected with the global
    /// domain through the one shared implementation, recorded
    /// for [`driver_domain`]. Custom `98`/`99` domains always
    /// intersect (never replace); a named-country factory domain
    /// is still only ever an intersection here — replacing the
    /// global country is the user/country-IE path's job, and a
    /// driver hint must not outrank either. Returns the
    /// intersected domain this device may use, or `None` when
    /// no global domain is installed yet (fail closed: the
    /// caller keeps its factory domain uninstalled rather than
    /// widening past an unknown global).
    pub fn hint_driver(factory: RegulatoryDomain) -> Option<RegulatoryDomain> {
        hint_driver_with(&ACTIVE_DOMAIN, factory)
    }

    pub(super) fn hint_driver_with(
        database: &Database,
        factory: RegulatoryDomain,
    ) -> Option<RegulatoryDomain> {
        let hint = crate::regdom_hint::Hint {
            alpha2: factory.country_code,
            source: crate::regdom_hint::HintSource::Driver,
        };
        if !crate::regdom_hint::valid_alpha2(hint.alpha2) {
            return None;
        }
        let mut state = database.state.lock();
        let global = state.domain.as_ref()?;
        let both = global.intersect(&factory);
        state.driver_domain = Some(Arc::new(both.clone()));
        Some(both)
    }

    /// The recorded driver-intersected domain, if a family has
    /// hinted one against the current global domain.
    pub fn driver_domain() -> Option<RegulatoryDomain> {
        ACTIVE_DOMAIN
            .state
            .lock()
            .driver_domain
            .as_ref()
            .map(|d| d.as_ref().clone())
    }

    /// Register (or replace) a wiphy's self-managed domain
    /// (#4072): GET_REG reports it with `self_managed=true`
    /// instead of the global domain. The domain is intersected
    /// with the global domain at registration when one is
    /// installed, so self-managed can restrict but never widen
    /// past the country in force.
    pub fn register_self_managed(key: u64, domain: RegulatoryDomain) {
        let mut state = ACTIVE_DOMAIN.state.lock();
        let domain = match state.domain.as_ref() {
            Some(global) => global.intersect(&domain),
            None => domain,
        };
        state.self_managed.retain(|(k, _)| *k != key);
        state.self_managed.push((key, domain));
    }

    /// Drop a wiphy's self-managed domain (detach).
    pub fn unregister_self_managed(key: u64) {
        ACTIVE_DOMAIN
            .state
            .lock()
            .self_managed
            .retain(|(k, _)| *k != key);
    }

    /// A wiphy's self-managed domain, if registered.
    pub fn self_managed_domain(key: u64) -> Option<RegulatoryDomain> {
        ACTIVE_DOMAIN
            .state
            .lock()
            .self_managed
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, d)| d.clone())
    }

    /// Start CAC for an AP span (#4071 sequence (c), shared
    /// owner): only when the global domain marks the span DFS,
    /// for the span's `span_cac_ms`. Non-DFS spans need no CAC
    /// and report `false` (nothing started), as do spans the
    /// domain does not cover at all.
    pub fn dfs_start_cac(center_mhz: u32, width_mhz: u32, now_ms: u64) -> bool {
        let mut state = ACTIVE_DOMAIN.state.lock();
        let Some(domain) = state.domain.clone() else {
            return false;
        };
        let (low, high) = span(center_mhz, width_mhz);
        let Some(cac_ms) = domain.span_cac_ms(low, high) else {
            return false;
        };
        state.dfs.start_cac(center_mhz, now_ms, cac_ms)
    }

    /// Radar detected on a span: every known DFS channel in it
    /// enters the 30-minute NOP. Returns channels hit.
    pub fn dfs_radar_detected(center_mhz: u32, width_mhz: u32, now_ms: u64) -> usize {
        ACTIVE_DOMAIN
            .state
            .lock()
            .dfs
            .radar_detected(center_mhz, width_mhz, now_ms)
    }

    /// Whether AP/host TX may operate on this span now: a
    /// non-DFS span the domain covers is usable; a DFS span
    /// only after its CAC completed and no radar since. An
    /// uncovered span is never usable.
    pub fn dfs_is_usable(center_mhz: u32, width_mhz: u32, now_ms: u64) -> bool {
        let mut state = ACTIVE_DOMAIN.state.lock();
        let Some(domain) = state.domain.clone() else {
            return false;
        };
        let (low, high) = span(center_mhz, width_mhz);
        if !domain.covers_span(low, high) {
            return false;
        }
        if !domain.span_is_dfs(low, high) {
            return true;
        }
        state.dfs.is_usable(center_mhz, now_ms)
    }

    /// Apply CAC/NOP deadline transitions; returns how many
    /// channels changed state (each owes an nl80211 DFS event).
    pub fn dfs_poll(now_ms: u64) -> usize {
        ACTIVE_DOMAIN.state.lock().dfs.poll(now_ms)
    }

    /// Plan a DFS vacate (#4071): judge each candidate against
    /// the live domain + DFS table (covered, bandwidth-legal,
    /// not in NOP, usable-now only when non-DFS or CAC-complete)
    /// and hand the survivors to the shared CSA planner. `None`
    /// means no legal target: the AP must stop transmitting.
    pub fn dfs_vacate_plan(
        candidates: &[crate::dfs_csa::Candidate],
        width_mhz: u32,
        now_ms: u64,
    ) -> Option<crate::dfs_csa::SwitchPlan> {
        let judged: Vec<crate::dfs_csa::Candidate> = candidates
            .iter()
            .map(|c| {
                let (low, high) = span(c.center_mhz, c.width_mhz);
                let mut c = *c;
                let mut state = ACTIVE_DOMAIN.state.lock();
                let covered = state
                    .domain
                    .as_ref()
                    .is_some_and(|d| d.allows_bandwidth(low, high, c.width_mhz));
                c.in_nop = matches!(
                    state.dfs.state(c.center_mhz, now_ms),
                    dfs::DfsChannelState::Nop { .. }
                );
                c.usable_now =
                    covered && dfs_is_usable_locked(&mut state, c.center_mhz, c.width_mhz, now_ms);
                c
            })
            .collect();
        crate::dfs_csa::plan_switch(&judged, width_mhz)
    }

    fn span(center_mhz: u32, width_mhz: u32) -> (u32, u32) {
        let half = width_mhz / 2;
        (
            center_mhz.saturating_sub(half),
            center_mhz.saturating_add(half),
        )
    }

    fn dfs_is_usable_locked(
        state: &mut State,
        center_mhz: u32,
        width_mhz: u32,
        now_ms: u64,
    ) -> bool {
        let Some(domain) = state.domain.clone() else {
            return false;
        };
        let (low, high) = span(center_mhz, width_mhz);
        if !domain.covers_span(low, high) {
            return false;
        }
        if !domain.span_is_dfs(low, high) {
            return true;
        }
        state.dfs.is_usable(center_mhz, now_ms)
    }

    pub(super) fn restore_after_disconnect_with(
        database: &Database,
        load: impl FnOnce([u8; 2]) -> Result<(RegulatoryDomain, u8), policy::Error>,
    ) -> Result<bool, policy::Error> {
        let Hint::CountryIe { previous } = database.state.lock().hint else {
            return Ok(false);
        };
        select_linux_hinted(database, || load(previous), Hint::Core)?;
        Ok(true)
    }

    pub(super) fn select_linux_with(
        database: &Database,
        load: impl FnOnce() -> Result<(RegulatoryDomain, u8), policy::Error>,
    ) -> Result<(), policy::Error> {
        select_linux_hinted(database, load, Hint::User)
    }

    fn select_linux_hinted(
        database: &Database,
        load: impl FnOnce() -> Result<(RegulatoryDomain, u8), policy::Error>,
        hint: Hint,
    ) -> Result<(), policy::Error> {
        let revision = {
            let state = database.state.lock();
            if !matches!(state.source, Source::Linux(_)) || state.domain.is_none() {
                return Err(policy::Error::Authority);
            }
            state.revision
        };
        let (domain, dfs) = load()?;
        let domain = Arc::new(domain);
        let retired = {
            let mut state = database.state.lock();
            if !matches!(state.source, Source::Linux(_))
                || state.revision != revision
                || state.revision == u64::MAX
                || state.domain.is_none()
            {
                return Err(policy::Error::Authority);
            }
            state.revision += 1;
            state.source = Source::Linux(dfs);
            state.hint = hint;
            // The factory intersection and every CAC were judged
            // against the old country; both must be re-derived.
            state.driver_domain = None;
            state.dfs = dfs::DfsTable::new();
            state.domain.replace(domain)
        };
        drop(retired);
        Ok(())
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn ensure_with(
        database: &Database,
        load: impl FnOnce() -> Result<RegulatoryDomain, policy::Error>,
    ) -> Result<Arc<RegulatoryDomain>, policy::Error> {
        ensure_source_with(database, || {
            load().map(|domain| (domain, Source::Deployment))
        })
    }

    pub(super) fn ensure_source_with(
        database: &Database,
        load: impl FnOnce() -> Result<(RegulatoryDomain, Source), policy::Error>,
    ) -> Result<Arc<RegulatoryDomain>, policy::Error> {
        let revision = {
            let state = database.state.lock();
            if let Some(domain) = &state.domain {
                return Ok(domain.clone());
            }
            // Never let revision exhaustion create a bootstrap ABA.
            if state.revision == u64::MAX {
                return Err(policy::Error::Authority);
            }
            state.revision
        };
        // Firmware lookup/invocation and decoding must happen without the
        // database's IRQ-disabling lock. Failed loads publish no partial state.
        let (loaded, source) = load()?;
        let loaded = Arc::new(loaded);
        let mut guard = database.state.lock();
        // A concurrently installed caller policy wins over this bootstrap.
        let selected = if let Some(domain) = &guard.domain {
            Ok(domain.clone())
        } else if guard.revision != revision {
            // An explicit clear during lookup wins over stale loaded bytes.
            Err(policy::Error::Authority)
        } else {
            guard.revision += 1;
            guard.source = source;
            guard.hint = Hint::Core;
            guard.domain = Some(loaded.clone());
            Ok(loaded.clone())
        };
        drop(guard);
        selected
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn smoke_regulatory_policy_boundaries() -> TestResult {
        let mut bytes = alloc::vec![0;28];
        bytes[..4].copy_from_slice(b"NRGD");
        bytes[4] = 1;
        bytes[6..8].copy_from_slice(b"US");
        bytes[8] = 1;
        bytes[12..16].copy_from_slice(&2402u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&2472u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&20u32.to_le_bytes());
        bytes[24] = 17;
        let domain = parse_policy(&bytes).unwrap();
        if domain.country_code != *b"US" || domain.rules[0].max_power_dbm != 17 {
            return TestResult::Fail("regulatory policy decode");
        }
        bytes[25] = 1 << 3;
        if parse_policy(&bytes)
            .ok()
            .is_none_or(|domain| domain.rules[0].flags != RegFlags::NO_IR)
        {
            return TestResult::Fail("NO_IR policy bit was lost or rejected");
        }
        bytes[25] = 0x80;
        if parse_policy(&bytes).is_ok() {
            return TestResult::Fail("unpaired installation fact accepted");
        }
        bytes[25] = 0;
        bytes.pop();
        if parse_policy(&bytes).is_ok() {
            return TestResult::Fail("truncated rule accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/regulatory", smoke_regulatory_policy_boundaries);

    /// NRGD v2 (#4071 slice a): the 20-byte rule carries `dfs_cac_ms`;
    /// v1 still decodes with CAC 0, and a v2 record at v1 length (or a
    /// v3 header) rejects instead of dropping the timeout.
    fn smoke_nrgd_v2_cac() -> TestResult {
        let mut bytes = alloc::vec![0; 32];
        bytes[..4].copy_from_slice(b"NRGD");
        bytes[4] = 2;
        bytes[6..8].copy_from_slice(b"DE");
        bytes[8] = 1;
        bytes[12..16].copy_from_slice(&5600u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&5650u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&20u32.to_le_bytes());
        bytes[24] = 23;
        bytes[25] = RegFlags::DFS.bits() as u8;
        bytes[28..32].copy_from_slice(&600_000u32.to_le_bytes());
        let Ok(domain) = parse_policy(&bytes) else {
            return TestResult::Fail("NRGD v2 record refused");
        };
        if domain.rules[0].dfs_cac_ms != 600_000 {
            return TestResult::Fail("NRGD v2 CAC lost");
        }
        bytes.truncate(28);
        if parse_policy(&bytes).is_ok() {
            return TestResult::Fail("truncated NRGD v2 rule accepted");
        }
        bytes.resize(32, 0);
        bytes[4] = 3;
        if parse_policy(&bytes).is_ok() {
            return TestResult::Fail("unknown NRGD version accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/regulatory", smoke_nrgd_v2_cac);

    /// #4072: regdom intersection only ever restricts — overlap
    /// narrowing, lesser bandwidth/power, unioned flags, longer
    /// CAC, non-overlap dropped.
    fn smoke_regdom_intersect() -> TestResult {
        let rule = |start, end, bw, power, flags, cac| RegRule {
            freq_start_mhz: start,
            freq_end_mhz: end,
            max_bandwidth_mhz: bw,
            max_power_dbm: power,
            flags,
            dfs_cac_ms: cac,
        };
        let global = RegulatoryDomain {
            country_code: *b"US",
            rules: alloc::vec![
                rule(2402, 2472, 40, 30, RegFlags::empty(), 0),
                rule(5170, 5330, 160, 23, RegFlags::DFS, 60_000),
                rule(5725, 5850, 80, 30, RegFlags::empty(), 0),
            ],
        };
        // Factory domain: 2.4 GHz capped at 20 dBm/20 MHz NO_IR,
        // 5 GHz only 5250-5330 at 17 dBm with 600 s CAC, no UNII-3.
        let factory = RegulatoryDomain {
            country_code: *b"00",
            rules: alloc::vec![
                rule(2402, 2472, 20, 20, RegFlags::NO_IR, 0),
                rule(5250, 5330, 80, 17, RegFlags::DFS, 600_000),
            ],
        };
        let both = global.intersect(&factory);
        if both.country_code != *b"US" || both.rules.len() != 2 {
            return TestResult::Fail("intersect kept wrong country or rule count");
        }
        let r24 = &both.rules[0];
        if (r24.freq_start_mhz, r24.freq_end_mhz) != (2402, 2472)
            || r24.max_bandwidth_mhz != 20
            || r24.max_power_dbm != 20
            || r24.flags != RegFlags::NO_IR
        {
            return TestResult::Fail("2.4 GHz intersect did not restrict");
        }
        let r5 = &both.rules[1];
        if (r5.freq_start_mhz, r5.freq_end_mhz) != (5250, 5330)
            || r5.max_bandwidth_mhz != 80
            || r5.max_power_dbm != 17
            || !r5.flags.contains(RegFlags::DFS)
            || r5.dfs_cac_ms != 600_000
        {
            return TestResult::Fail("5 GHz intersect wrong");
        }
        if both.rule_for(5800).is_some() {
            return TestResult::Fail("non-overlapping spectrum survived intersect");
        }
        // Intersection is commutative in rules (country aside).
        if factory.intersect(&global).rules != both.rules {
            return TestResult::Fail("intersect not commutative in rules");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/regulatory", smoke_regdom_intersect);

    /// cfg80211 `regulatory_hint_country_ie` / `regulatory_hint_disconnect`:
    /// the AP's country replaces a core (world) domain while connected and
    /// is restored on disconnect; a user country is never overridden; a
    /// signed deployment or caller policy is not a Linux-database country;
    /// world/custom markers and malformed alpha2 are ignored.
    fn smoke_regulatory_country_ie_hint_and_restore() -> TestResult {
        use db::{
            ensure_source_with, hint_country_ie_with, restore_after_disconnect_with,
            select_linux_with, Database, Hint, Source,
        };
        let country = |alpha2: [u8; 2]| RegulatoryDomain {
            country_code: alpha2,
            rules: alloc::vec![rule(2402, 2482, 40, RegFlags::empty())],
        };
        let load = |alpha2: [u8; 2]| Ok((country(alpha2), 0));
        let state = |database: &Database| {
            let state = database.state.lock();
            (state.hint, state.domain.as_ref().map(|d| d.country_code))
        };
        let database = Database::new();
        ensure_source_with(&database, || Ok((country(*b"00"), Source::Linux(0)))).unwrap();
        for ignored in [*b"00", *b"99", *b"98", *b"de", [0, 0]] {
            if !matches!(hint_country_ie_with(&database, ignored, load), Ok(false)) {
                return TestResult::Fail("world/custom/malformed alpha2 taken as a country");
            }
        }
        if !matches!(hint_country_ie_with(&database, *b"DE", load), Ok(true))
            || state(&database) != (Hint::CountryIe { previous: *b"00" }, Some(*b"DE"))
        {
            return TestResult::Fail("AP country not applied over the world domain");
        }
        // Roaming to an AP of another country keeps the original to restore.
        if !matches!(hint_country_ie_with(&database, *b"FR", load), Ok(true))
            || state(&database) != (Hint::CountryIe { previous: *b"00" }, Some(*b"FR"))
            || !matches!(hint_country_ie_with(&database, *b"FR", load), Ok(false))
        {
            return TestResult::Fail("second AP country, or a repeated hint");
        }
        if !matches!(restore_after_disconnect_with(&database, load), Ok(true))
            || state(&database) != (Hint::Core, Some(*b"00"))
            || !matches!(restore_after_disconnect_with(&database, load), Ok(false))
        {
            return TestResult::Fail("disconnect did not restore the previous domain once");
        }
        // A user choice wins over every AP.
        if select_linux_with(&database, || Ok((country(*b"US"), 0))).is_err()
            || !matches!(hint_country_ie_with(&database, *b"DE", load), Ok(false))
            || state(&database) != (Hint::User, Some(*b"US"))
            || !matches!(restore_after_disconnect_with(&database, load), Ok(false))
        {
            return TestResult::Fail("AP country overrode the user's country");
        }
        // A deployment policy is not a Linux-database country.
        let deployed = Database::new();
        ensure_source_with(&deployed, || Ok((country(*b"GB"), Source::Deployment))).unwrap();
        if !matches!(hint_country_ie_with(&deployed, *b"DE", load), Ok(false))
            || state(&deployed).1 != Some(*b"GB")
        {
            return TestResult::Fail("AP country replaced a deployment policy");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "wireless/regulatory",
        smoke_regulatory_country_ie_hint_and_restore
    );

    fn rule(start: u32, end: u32, bandwidth: u32, flags: RegFlags) -> RegRule {
        RegRule {
            freq_start_mhz: start,
            freq_end_mhz: end,
            max_bandwidth_mhz: bandwidth,
            max_power_dbm: 23,
            flags,
            dfs_cac_ms: 0,
        }
    }

    /// wireless-regdb `US`: `(5170 - 5250 @ 80), (23), AUTO-BW` then
    /// `(5250 - 5330 @ 80), (23), DFS, AUTO-BW` must join into 160 MHz.
    fn smoke_regulatory_auto_bw_chain_admits_and_refuses_160() -> TestResult {
        let auto = RegFlags::AUTO_BW;
        let mut domain = RegulatoryDomain {
            country_code: *b"US",
            rules: alloc::vec![
                rule(5170, 5250, 80, auto),
                rule(5250, 5330, 80, auto | RegFlags::DFS),
                rule(5490, 5730, 160, RegFlags::DFS),
                rule(5735, 5835, 80, RegFlags::empty()),
            ],
        };
        if domain.max_bandwidth(0) != 160
            || domain.max_bandwidth(1) != 160
            || !domain.allows_bandwidth(5170, 5330, 160)
        {
            return TestResult::Fail("AUTO_BW run did not join 5170-5330 into 160 MHz");
        }
        // A rule wide enough on its own admits 160 directly.
        if domain.max_bandwidth(2) != 160 || !domain.allows_bandwidth(5490, 5650, 160) {
            return TestResult::Fail("direct 160 MHz rule refused");
        }
        // No AUTO_BW: the rule's own maximum binds, and a gap ends a run.
        if domain.max_bandwidth(3) != 80 || domain.allows_bandwidth(5735, 5835, 160) {
            return TestResult::Fail("plain 80 MHz rule admitted 160");
        }
        // One side without AUTO_BW keeps its own 80 MHz: the crossing fails.
        domain.rules[1].flags = RegFlags::DFS;
        if domain.max_bandwidth(1) != 80 || domain.allows_bandwidth(5170, 5330, 160) {
            return TestResult::Fail("one-sided AUTO_BW crossed a rule boundary");
        }
        domain.rules[1].flags = auto | RegFlags::DFS;
        // NO_160MHZ on either constituent rule caps the run at 80 MHz.
        domain.rules[0].flags = auto | RegFlags::NO_160MHZ;
        if domain.max_bandwidth(0) != 80
            || domain.allows_bandwidth(5170, 5330, 160)
            || !domain.allows_bandwidth(5170, 5250, 80)
        {
            return TestResult::Fail("NO_160MHZ did not cap the AUTO_BW run");
        }
        domain.rules[0].flags = auto;
        // A gap between rules ends the run (reg_get_max_bandwidth_from_range).
        domain.rules[1].freq_start_mhz = 5260;
        if domain.max_bandwidth(0) != 80 || domain.max_bandwidth(1) != 70 {
            return TestResult::Fail("AUTO_BW run crossed a frequency gap");
        }
        if domain.max_bandwidth(9) != 0 {
            return TestResult::Fail("out-of-range rule index had bandwidth");
        }
        // Coverage is part of the bandwidth test: a span past the last
        // rule, across the 5330-5490 gap, or with no overlapping rule at
        // all is refused, never vacuously allowed.
        domain.rules[1].freq_start_mhz = 5250;
        if !domain.covers_span(5170, 5330)
            || domain.covers_span(5170, 5400)
            || domain.covers_span(5330, 5490)
            || domain.covers_span(5250, 5250)
            || domain.allows_bandwidth(5250, 5410, 160)
            || domain.allows_bandwidth(5400, 5420, 20)
        {
            return TestResult::Fail("uncovered span admitted by bandwidth test");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "wireless/regulatory",
        smoke_regulatory_auto_bw_chain_admits_and_refuses_160
    );

    /// NRGD flags2 (rule byte 14) carries AUTO_BW / NO_160MHZ; its unknown
    /// bits and the last reserved byte stay rejected.
    fn smoke_regulatory_policy_second_flag_byte() -> TestResult {
        let mut bytes = alloc::vec![0; 28];
        bytes[..4].copy_from_slice(b"NRGD");
        bytes[4] = 1;
        bytes[6..8].copy_from_slice(b"US");
        bytes[8] = 1;
        bytes[12..16].copy_from_slice(&5170u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&5250u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&80u32.to_le_bytes());
        bytes[24] = 23;
        bytes[25] = 1;
        bytes[26] = 0b11;
        if parse_policy(&bytes).ok().is_none_or(|d| {
            d.rules[0].flags != RegFlags::DFS | RegFlags::AUTO_BW | RegFlags::NO_160MHZ
        }) {
            return TestResult::Fail("flags2 AUTO_BW/NO_160MHZ lost or rejected");
        }
        bytes[26] = 0b100;
        if parse_policy(&bytes).is_ok() {
            return TestResult::Fail("unknown flags2 bit accepted");
        }
        bytes[26] = 0;
        bytes[27] = 1;
        if parse_policy(&bytes).is_ok() {
            return TestResult::Fail("reserved rule byte accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "wireless/regulatory",
        smoke_regulatory_policy_second_flag_byte
    );
}

#[cfg(any(test, feature = "kernel-test"))]
mod reg_wiring_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn rule(start: u32, end: u32, bw: u32, power: i8, flags: RegFlags) -> RegRule {
        RegRule {
            freq_start_mhz: start,
            freq_end_mhz: end,
            max_bandwidth_mhz: bw,
            max_power_dbm: power,
            flags,
            dfs_cac_ms: 0,
        }
    }

    /// #4073: 6 GHz span admission judges every overlapping
    /// rule (AUTO_BW crossing, NO_160MHZ, NO_6GHZ_VLP_CLIENT on
    /// the far rule, AFC for standard power) and returns the
    /// binding PSD/flat cap.
    fn smoke_6ghz_span_admission() -> TestResult {
        let auto = RegFlags::AUTO_BW;
        let mut domain = RegulatoryDomain {
            country_code: *b"KR",
            rules: alloc::vec![
                rule(5925, 6105, 80, 24, auto),
                rule(6105, 6285, 80, 24, auto),
            ],
        };
        // AUTO-BW crossing admits 160; PSD -1 dBm/MHz binds at
        // 21.04 dBm under the flat 24 dBm.
        if domain.admit_6ghz_span(6025, 6185, 160, PowerType6Ghz::Lpi, false, Some(-100))
            != Some(2104)
        {
            return TestResult::Fail("AUTO_BW 160 MHz LPI span refused or cap wrong");
        }
        // Standard power without AFC refuses; with AFC admits.
        if domain
            .admit_6ghz_span(6025, 6185, 160, PowerType6Ghz::Sp, false, None)
            .is_some()
            || domain
                .admit_6ghz_span(6025, 6185, 160, PowerType6Ghz::Sp, true, None)
                .is_none()
        {
            return TestResult::Fail("standard-power AFC gate wrong");
        }
        // NO_6GHZ_VLP_CLIENT on the far constituent rule refuses
        // a VLP client span crossing into it.
        domain.rules[1].flags |= RegFlags::NO_6GHZ_VLP_CLIENT;
        if domain
            .admit_6ghz_span(6025, 6185, 160, PowerType6Ghz::Vlp, false, None)
            .is_some()
            || domain
                .admit_6ghz_span(5945, 6025, 80, PowerType6Ghz::Vlp, false, None)
                .is_none()
        {
            return TestResult::Fail("far-rule NO_6GHZ_VLP_CLIENT not judged");
        }
        domain.rules[1].flags = auto | RegFlags::NO_160MHZ;
        if domain
            .admit_6ghz_span(6025, 6185, 160, PowerType6Ghz::Lpi, false, None)
            .is_some()
        {
            return TestResult::Fail("NO_160MHZ span admitted 160");
        }
        // Below 5925 is not a 6 GHz span at all.
        if domain
            .admit_6ghz_span(5180, 5260, 80, PowerType6Ghz::Lpi, false, None)
            .is_some()
        {
            return TestResult::Fail("5 GHz span admitted as 6 GHz");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/regulatory", smoke_6ghz_span_admission);

    /// #4071/#4072 db wiring: driver hint intersects (custom
    /// 98 included), DFS CAC gates usability, radar forces NOP,
    /// and a domain change resets both.
    #[cfg(feature = "kernel")]
    fn smoke_reg_db_wiring() -> TestResult {
        use db::{Database, Hint, Source};
        let database = Database::new();
        let global = RegulatoryDomain {
            country_code: *b"US",
            rules: alloc::vec![
                rule(5170, 5330, 160, 23, RegFlags::DFS),
                rule(5735, 5835, 80, 30, RegFlags::empty()),
            ],
        };
        if db::ensure_source_with(&database, || Ok((global, Source::Linux(0)))).is_err() {
            return TestResult::Fail("bootstrap failed");
        }
        let _ = Hint::Core;
        // Custom factory domain: only UNII-3 at 20 dBm.
        let factory = RegulatoryDomain {
            country_code: *b"98",
            rules: alloc::vec![rule(5735, 5835, 80, 20, RegFlags::empty())],
        };
        let Some(both) = db::hint_driver_with(&database, factory) else {
            return TestResult::Fail("driver hint refused");
        };
        if both.country_code != *b"US" || both.rules.len() != 1 || both.rules[0].max_power_dbm != 20
        {
            return TestResult::Fail("driver hint did not intersect");
        }
        // Malformed factory alpha2 refuses.
        let bad = RegulatoryDomain {
            country_code: *b"u1",
            rules: alloc::vec![],
        };
        if db::hint_driver_with(&database, bad).is_some() {
            return TestResult::Fail("malformed driver alpha2 accepted");
        }
        TestResult::Pass
    }
    #[cfg(feature = "kernel")]
    kernel_test_in!("wireless/regulatory", smoke_reg_db_wiring);
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "reg/wmm_rule_tests.rs"]
mod wmm_rule_tests;
