// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Thunderbolt security levels and device authorization — the policy
//! model behind Linux's `/sys/bus/thunderbolt/devices/domainX/security`
//! and per-device `authorized`/`key`/`boot` attributes.
//!
//! Linux reference: `Documentation/ABI/testing/sysfs-bus-thunderbolt`
//! (security, authorized, key, boot, boot_acl, deauthorization) and
//! `Documentation/admin-guide/thunderbolt.rst` ("Security levels and
//! how to use them"). The level strings and the authorized/key write
//! values below are copied from that ABI.
//!
//! Why this exists: a tunneled PCIe device is a DMA master, so Linux
//! gates PCIe tunnel creation on user authorization. The Linux
//! *software* connection manager — the one NARF's native CM mirrors —
//! advertises security level `user` and creates no PCIe tunnel until
//! the device is authorized; DisplayPort and USB tunnels are not
//! gated. This module is the policy model (levels, admission,
//! authorized/key/boot_acl parsing) plus the live per-domain state
//! the CM enforces: a domain starts at [`SOFTWARE_CM_LEVEL`], so
//! PCIe tunnels are held until the device router is authorized
//! through [`authorize_device`] (the call the sysfs `authorized`
//! write makes, `sysfs::publish_domain`), and
//! `tunnel::reconcile` / tunnel activation / suspend-resume replay
//! all consult [`admits_tunnel`] before programming a PCIe path.
//! DisplayPort and USB tunnels are never gated, as in Linux.

use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::sync::{with_shared_alloc, SharedRegistryLock};

use super::{cm::route_depth, tunnel::Protocol};

/// Thunderbolt security level of a domain, as read from
/// `domainX/security` in Linux. The strings are the ABI.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SecurityLevel {
    /// `none`: all devices are automatically authorized.
    None,
    /// `user`: devices are authorized only by writing `authorized`.
    User,
    /// `secure`: like `user`, plus a key challenge for devices that
    /// support secure connect.
    Secure,
    /// `dponly`: DisplayPort (and USB) tunnels automatically; no
    /// PCIe tunnels are created.
    DpOnly,
    /// `usbonly`: USB controller (and DisplayPort) of the connected
    /// dock automatically; PCIe links downstream of the dock are
    /// removed.
    UsbOnly,
    /// `nopcie`: USB4 system where PCIe tunneling is disabled from
    /// the BIOS.
    NoPcie,
}

/// The level the Linux software connection manager advertises: it
/// "only supports `user` security level and is expected to be
/// accompanied with an IOMMU based DMA protection"
/// (admin-guide/thunderbolt.rst). NARF's native CM is a software CM,
/// so this is the Linux-parity default once authorization is wired.
pub const SOFTWARE_CM_LEVEL: SecurityLevel = SecurityLevel::User;

impl SecurityLevel {
    /// The exact string Linux renders in `domainX/security`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::User => "user",
            Self::Secure => "secure",
            Self::DpOnly => "dponly",
            Self::UsbOnly => "usbonly",
            Self::NoPcie => "nopcie",
        }
    }

    /// Parse a level string as Linux renders it (a trailing newline,
    /// as sysfs reads produce, is accepted). Unknown strings are
    /// refused, never defaulted: misreading the level must not
    /// silently widen admission.
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text.trim_end_matches(['\n', '\r']) {
            "none" => Self::None,
            "user" => Self::User,
            "secure" => Self::Secure,
            "dponly" => Self::DpOnly,
            "usbonly" => Self::UsbOnly,
            "nopcie" => Self::NoPcie,
            _ => return None,
        })
    }

    /// Whether this level ever creates PCIe tunnels. `dponly` and
    /// `nopcie` never do, whatever userspace writes.
    pub fn pcie_ever(self) -> bool {
        !matches!(self, Self::DpOnly | Self::NoPcie)
    }

    /// Whether a tunnel of `protocol` to a device router at `depth`
    /// (host router is depth 0, its direct device depth 1) may be
    /// created for a device whose authorization state is
    /// `authorized`.
    ///
    /// DisplayPort and USB tunnels are never gated by authorization
    /// in Linux; only PCIe (the DMA-master path) is. Under
    /// `user`/`secure` a PCIe tunnel waits for authorization. Under
    /// `usbonly` the dock's own PCIe link (depth 1, carrying its USB
    /// controller) is automatic and everything downstream of the
    /// dock is refused.
    pub fn admits(self, protocol: Protocol, authorized: bool, depth: u32) -> bool {
        if protocol != Protocol::Pcie {
            return true;
        }
        match self {
            Self::None => true,
            Self::User | Self::Secure => authorized,
            Self::DpOnly | Self::NoPcie => false,
            Self::UsbOnly => depth <= 1,
        }
    }
}

/// Per-device authorization state, mirroring the Linux device
/// attributes `authorized`, `boot` and `key`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceAuth {
    /// `authorized`: PCIe tunnels may be created for this device.
    pub authorized: bool,
    /// `boot`: the device was already authorized on boot (pre-boot
    /// ACL), as opposed to authorized by userspace after connect.
    pub boot: bool,
    /// `key`: the 32-byte secure-connect key, when one has been
    /// written. Present only for devices that support secure
    /// connect in Linux; the model just records it.
    pub key: Option<[u8; 32]>,
}

/// What a write to the Linux `authorized` attribute asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthorizeWrite {
    /// `0`: de-authorize. Only supported when the domain's
    /// `deauthorization` attribute contains 1.
    Deauthorize,
    /// `1` with no key staged: authorize and connect.
    Authorize,
    /// `1` with a key staged: the 32-byte key is added to the
    /// device NVM and the device is authorized.
    AuthorizeWithKey,
    /// `2` with a key staged: send a challenge based on the key;
    /// authorize only if the device's response is valid.
    Challenge,
}

/// Why an `authorized` write was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthorizeError {
    /// Not one of `0`, `1`, `2`.
    InvalidValue,
    /// `0` while the domain does not support deauthorization.
    DeauthorizationUnsupported,
    /// `2` (challenge) with no key staged in the `key` attribute.
    KeyRequired,
}

impl DeviceAuth {
    /// The `authorized` attribute contents: `0` or `1`, as Linux
    /// renders it (contents are 0 while not yet authorized).
    pub fn authorized_str(&self) -> &'static str {
        if self.authorized {
            "1"
        } else {
            "0"
        }
    }

    /// The `boot` attribute contents.
    pub fn boot_str(&self) -> &'static str {
        if self.boot {
            "1"
        } else {
            "0"
        }
    }

    /// Stage a `key` attribute write: a 32-byte hex string (64 hex
    /// digits) sets the key; an empty string clears it and regular
    /// authorization can be used again. Anything else is refused
    /// and leaves the previous key untouched.
    pub fn write_key(&mut self, text: &str) -> Result<(), AuthorizeError> {
        let text = text.trim_end_matches(['\n', '\r']);
        if text.is_empty() {
            self.key = None;
            return Ok(());
        }
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return Err(AuthorizeError::InvalidValue);
        }
        let mut key = [0u8; 32];
        for (i, pair) in bytes.chunks_exact(2).enumerate() {
            let hi = hex_digit(pair[0]).ok_or(AuthorizeError::InvalidValue)?;
            let lo = hex_digit(pair[1]).ok_or(AuthorizeError::InvalidValue)?;
            key[i] = (hi << 4) | lo;
        }
        self.key = Some(key);
        Ok(())
    }

    /// Interpret an `authorized` attribute write against this
    /// device's staged key and the domain's deauthorization
    /// support. Pure: applying the returned action (creating or
    /// tearing down PCIe tunnels, running the challenge) is the
    /// caller's work.
    pub fn parse_authorize_write(
        &self,
        text: &str,
        deauthorization_supported: bool,
    ) -> Result<AuthorizeWrite, AuthorizeError> {
        match text.trim_end_matches(['\n', '\r']) {
            "0" => {
                if deauthorization_supported {
                    Ok(AuthorizeWrite::Deauthorize)
                } else {
                    Err(AuthorizeError::DeauthorizationUnsupported)
                }
            }
            "1" => Ok(if self.key.is_some() {
                AuthorizeWrite::AuthorizeWithKey
            } else {
                AuthorizeWrite::Authorize
            }),
            "2" => {
                if self.key.is_some() {
                    Ok(AuthorizeWrite::Challenge)
                } else {
                    Err(AuthorizeError::KeyRequired)
                }
            }
            _ => Err(AuthorizeError::InvalidValue),
        }
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The domain `boot_acl` attribute: a comma-separated list of device
/// unique_ids allowed to connect automatically during system
/// startup. The list always holds the maximum supported number of
/// entries, unused ones empty, so userspace can tell how many the
/// controller supports; software always writes the full list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootAcl {
    entries: Vec<String>,
}

impl BootAcl {
    /// An ACL with `capacity` slots, all unused — what a domain with
    /// no pre-boot devices renders.
    pub fn empty(capacity: usize) -> Self {
        Self {
            entries: alloc::vec![String::new(); capacity],
        }
    }

    /// Parse a full-list write. The entry count must match the
    /// capacity exactly (Linux takes the whole list every write);
    /// a short or long list is refused rather than truncated.
    pub fn parse(text: &str, capacity: usize) -> Option<Self> {
        let text = text.trim_end_matches(['\n', '\r']);
        let entries: Vec<String> = if text.is_empty() && capacity == 0 {
            Vec::new()
        } else {
            text.split(',').map(String::from).collect()
        };
        if entries.len() != capacity {
            return None;
        }
        Some(Self { entries })
    }

    /// Render as Linux does: every slot, comma-separated, unused
    /// slots empty.
    pub fn render(&self) -> String {
        self.entries.join(",")
    }

    /// How many unique_ids the controller supports.
    pub fn capacity(&self) -> usize {
        self.entries.len()
    }

    /// Whether `unique_id` is allowed to connect automatically at
    /// boot. Empty slots never match, including an empty query.
    pub fn contains(&self, unique_id: &str) -> bool {
        !unique_id.is_empty() && self.entries.iter().any(|e| e == unique_id)
    }
}

// ── Live per-domain enforcement state ───────────────────────────
//
// The registry the CM actually enforces. Keyed by (domain, route):
// route strings are meaningful only within their domain, and a
// route names a position in the tree, not a device identity — so
// authorization must not survive the device leaving that position.
// These invalidation paths keep it honest: `topology::confirm_routers`
// compares every scanned device's UID with the one recorded at its
// route and calls `forget_subtree` for one that changed, as an unplug
// event does for the detached subtree, before the replacement is
// scanned; it and every reconcile pass call `prune_absent` to drop
// entries no confirmed router backs; `hold_unproven` withdraws an
// approval that a sleep left unproven; and `forget_domain` on CM exit
// drops the whole domain.

/// Software-CM `boot_acl` slot count. Linux renders the full
/// list with unused slots empty so userspace can tell how many
/// entries the controller supports; for the software CM the
/// capacity is policy, not a hardware register, and is fixed
/// here so the sysfs rendering is stable across writes.
pub const BOOT_ACL_CAPACITY: usize = 16;

#[derive(Debug)]
struct DomainSecurity {
    domain: u32,
    level: SecurityLevel,
    devices: Vec<(u64, DeviceAuth)>,
    boot_acl: BootAcl,
}

static DOMAINS: SharedRegistryLock<Vec<DomainSecurity>> = SharedRegistryLock::new(Vec::new());

fn domain_mut(domains: &mut Vec<DomainSecurity>, domain: u32) -> &mut DomainSecurity {
    let index = match domains.iter().position(|d| d.domain == domain) {
        Some(i) => i,
        None => {
            domains.push(DomainSecurity {
                domain,
                level: SOFTWARE_CM_LEVEL,
                devices: Vec::new(),
                boot_acl: BootAcl::empty(BOOT_ACL_CAPACITY),
            });
            domains.len() - 1
        }
    };
    &mut domains[index]
}

/// The domain's security level — what `domainX/security` renders.
/// A domain the CM has not touched yet is at the software-CM
/// default, [`SOFTWARE_CM_LEVEL`] (`user`).
pub fn security_level(domain: u32) -> SecurityLevel {
    DOMAINS
        .lock()
        .iter()
        .find(|d| d.domain == domain)
        .map_or(SOFTWARE_CM_LEVEL, |d| d.level)
}

/// Set the domain's security level. Internal CM policy selection,
/// not a userspace write: the Linux `security` attribute is
/// read-only, set by firmware or the connection manager. Takes
/// effect on the next reconcile pass, which tears down live PCIe
/// tunnels the new level no longer admits.
pub fn set_security_level(domain: u32, level: SecurityLevel) {
    domain_mut(&mut DOMAINS.lock(), domain).level = level;
}

/// Authorization snapshot for the device router at `route` in
/// `domain` — what its `authorized`/`boot`/`key` attributes
/// render. A router with no entry is unauthorized with no key,
/// exactly a freshly connected device under `user`.
pub fn device_auth(domain: u32, route: u64) -> DeviceAuth {
    DOMAINS
        .lock()
        .iter()
        .find(|d| d.domain == domain)
        .and_then(|d| d.devices.iter().find(|(r, _)| *r == route))
        .map_or_else(DeviceAuth::default, |(_, auth)| auth.clone())
}

/// Authorize the device router at `route` — the plain
/// `authorized=1` path: PCIe tunnels to it may be created from
/// the next reconcile pass. Refused (`false`, state unchanged)
/// when the domain level never admits PCIe (`dponly`/`nopcie`,
/// where Linux hides `authorized` entirely) and when the level
/// is `secure` with a key staged, where authorization must go
/// through the key challenge instead of a plain write — the
/// challenge protocol is not implemented yet, and a plain
/// authorize must not silently bypass it.
pub fn authorize_device(domain: u32, route: u64) -> bool {
    let mut domains = DOMAINS.lock();
    let state = domain_mut(&mut domains, domain);
    if !state.level.pcie_ever() {
        return false;
    }
    let auth = match state.devices.iter_mut().find(|(r, _)| *r == route) {
        Some((_, auth)) => auth,
        None => {
            state.devices.push((route, DeviceAuth::default()));
            &mut state.devices.last_mut().unwrap().1
        }
    };
    if state.level == SecurityLevel::Secure && auth.key.is_some() {
        return false;
    }
    auth.authorized = true;
    true
}

/// Deauthorize the device router at `route` — the
/// `authorized=0` path. Any live PCIe tunnel to it is torn down
/// by the next reconcile pass, and a tunnel quiesced for suspend
/// is not replayed. The staged key, if any, is kept, as Linux
/// keeps it for a later re-authorization.
pub fn deauthorize_device(domain: u32, route: u64) {
    let mut domains = DOMAINS.lock();
    let state = domain_mut(&mut domains, domain);
    if let Some((_, auth)) = state.devices.iter_mut().find(|(r, _)| *r == route) {
        auth.authorized = false;
    }
}

/// The domain's live `boot_acl` — what `domainX/boot_acl`
/// renders (full list, unused slots empty).
pub fn boot_acl(domain: u32) -> BootAcl {
    DOMAINS
        .lock()
        .iter()
        .find(|d| d.domain == domain)
        .map_or_else(|| BootAcl::empty(BOOT_ACL_CAPACITY), |d| d.boot_acl.clone())
}

/// Replace the domain's `boot_acl` from a sysfs write. Full-list
/// semantics: a short/long list is refused and the previous ACL
/// is kept, exactly as [`BootAcl::parse`] specifies.
pub fn write_boot_acl(domain: u32, text: &str) -> bool {
    let acl = with_shared_alloc(|| BootAcl::parse(text, BOOT_ACL_CAPACITY));
    let Some(acl) = acl else {
        return false;
    };
    domain_mut(&mut DOMAINS.lock(), domain).boot_acl = acl;
    true
}

/// Apply the boot ACL to a router whose DROM `unique_id` is
/// known: a listed device is authorized automatically and its
/// `boot` attribute reads 1, as Linux pre-boot ACL devices do.
/// Refused (state unchanged) when the level never admits PCIe
/// or the id is not listed; an empty id never matches.
pub fn apply_boot_acl(domain: u32, route: u64, unique_id: &str) -> bool {
    let mut domains = DOMAINS.lock();
    let state = domain_mut(&mut domains, domain);
    if !state.level.pcie_ever() || !state.boot_acl.contains(unique_id) {
        return false;
    }
    let auth = match state.devices.iter_mut().find(|(r, _)| *r == route) {
        Some((_, auth)) => auth,
        None => {
            state.devices.push((route, DeviceAuth::default()));
            &mut state.devices.last_mut().unwrap().1
        }
    };
    auth.authorized = true;
    auth.boot = true;
    true
}

/// Stage (or clear, with an empty write) the secure-connect
/// `key` for the router at `route` — the sysfs `key` write.
/// The key is never read back; `authorized=1/2` with a staged
/// key still refuses in sysfs until the challenge protocol
/// lands, so staging alone never authorizes anything.
pub fn stage_key(domain: u32, route: u64, text: &str) -> Result<(), AuthorizeError> {
    let mut domains = DOMAINS.lock();
    let state = domain_mut(&mut domains, domain);
    let auth = match state.devices.iter_mut().find(|(r, _)| *r == route) {
        Some((_, auth)) => auth,
        None => {
            state.devices.push((route, DeviceAuth::default()));
            &mut state.devices.last_mut().unwrap().1
        }
    };
    auth.write_key(text)
}

/// Whether the CM may program a tunnel of `protocol` to the
/// device router at `route` in `domain` right now: the domain
/// level's admission rule ([`SecurityLevel::admits`]) against
/// the device's live authorization state and tree depth. This
/// is the one predicate reconcile, tunnel activation and
/// suspend/resume replay all gate PCIe programming on.
pub fn admits_tunnel(domain: u32, protocol: Protocol, route: u64) -> bool {
    let domains = DOMAINS.lock();
    let (level, authorized) = match domains.iter().find(|d| d.domain == domain) {
        Some(state) => (
            state.level,
            state
                .devices
                .iter()
                .find(|(r, _)| *r == route)
                .is_some_and(|(_, auth)| auth.authorized),
        ),
        None => (SOFTWARE_CM_LEVEL, false),
    };
    level.admits(protocol, authorized, route_depth(route))
}

/// Drop authorization entries for routers no longer present in
/// the domain's scanned topology, so a device that leaves and
/// is replaced at the same route does not inherit the previous
/// device's authorization. Called by `tunnel::reconcile` with
/// the routes its snapshot carries.
pub(crate) fn prune_absent(domain: u32, present_routes: &[u64]) {
    if let Some(state) = DOMAINS.lock().iter_mut().find(|d| d.domain == domain) {
        state
            .devices
            .retain(|(route, _)| present_routes.contains(route));
    }
}

/// Drop every authorization entry in the subtree rooted at
/// `root` (the unplugged router and everything downstream of
/// it), before the replacement device at that route is scanned.
/// Called from the CM's unplug-event handling, alongside the
/// tunnel teardown for the same subtree.
pub(crate) fn forget_subtree(domain: u32, root: u64) {
    let depth = route_depth(root);
    if let Some(state) = DOMAINS.lock().iter_mut().find(|d| d.domain == domain) {
        state
            .devices
            .retain(|(route, _)| depth != 0 && route & ((1u64 << (depth * 8)) - 1) != root);
    }
}

/// Under `secure`, withdraw the approval of every device with a key
/// after a sleep. There a UID is not enough: the device must answer a
/// challenge before it is approved again, and this CM cannot send one
/// yet (see [`authorize_device`]). The key is kept, so it must be cleared
/// before a plain approval works. The other levels go by the UID alone,
/// as Linux's software CM does.
pub(crate) fn hold_unproven(domain: u32) {
    if let Some(state) = DOMAINS
        .lock()
        .iter_mut()
        .find(|d| d.domain == domain && d.level == SecurityLevel::Secure)
    {
        for (_, auth) in state.devices.iter_mut() {
            auth.authorized &= auth.key.is_none();
        }
    }
}

/// Drop the domain's whole security state on CM exit. A later
/// CM for the same domain starts again at [`SOFTWARE_CM_LEVEL`]
/// with nothing authorized.
pub(crate) fn forget_domain(domain: u32) {
    DOMAINS.lock().retain(|d| d.domain != domain);
}

#[doc(hidden)]
pub fn __reset_security_for_test() {
    DOMAINS.lock().clear();
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn tb_security_levels_round_trip_linux_strings() -> TestResult {
        // The six level strings are the sysfs ABI; a typo here makes
        // bolt/udev misread the domain. Round-trip every level and
        // refuse near-misses instead of defaulting.
        for level in [
            SecurityLevel::None,
            SecurityLevel::User,
            SecurityLevel::Secure,
            SecurityLevel::DpOnly,
            SecurityLevel::UsbOnly,
            SecurityLevel::NoPcie,
        ] {
            if SecurityLevel::parse(level.as_str()) != Some(level) {
                return TestResult::Fail("tb: security level does not round-trip");
            }
            let mut with_newline = String::from(level.as_str());
            with_newline.push('\n');
            if SecurityLevel::parse(&with_newline) != Some(level) {
                return TestResult::Fail("tb: security level rejects sysfs newline");
            }
        }
        if SecurityLevel::parse("USER").is_some()
            || SecurityLevel::parse("iommu+user").is_some()
            || SecurityLevel::parse("").is_some()
        {
            return TestResult::Fail("tb: unknown security level was accepted");
        }
        if SOFTWARE_CM_LEVEL != SecurityLevel::User {
            return TestResult::Fail("tb: software CM level is not Linux user");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/security",
        tb_security_levels_round_trip_linux_strings
    );

    fn tb_security_admission_gates_only_pcie() -> TestResult {
        // Linux gates PCIe tunnel creation on authorization; DP and
        // USB tunnels are created regardless of level or state.
        for level in [
            SecurityLevel::None,
            SecurityLevel::User,
            SecurityLevel::Secure,
            SecurityLevel::DpOnly,
            SecurityLevel::UsbOnly,
            SecurityLevel::NoPcie,
        ] {
            for protocol in [Protocol::DisplayPort, Protocol::Usb3] {
                if !level.admits(protocol, false, 1) {
                    return TestResult::Fail("tb: DP/USB tunnel gated by security");
                }
            }
        }
        let pcie = Protocol::Pcie;
        // none: automatic. user/secure: only once authorized.
        if !SecurityLevel::None.admits(pcie, false, 1)
            || SecurityLevel::User.admits(pcie, false, 1)
            || !SecurityLevel::User.admits(pcie, true, 1)
            || SecurityLevel::Secure.admits(pcie, false, 1)
            || !SecurityLevel::Secure.admits(pcie, true, 1)
        {
            return TestResult::Fail("tb: user/secure PCIe admission wrong");
        }
        // dponly/nopcie: never, even if something claims authorized.
        if SecurityLevel::DpOnly.admits(pcie, true, 1)
            || SecurityLevel::NoPcie.admits(pcie, true, 1)
            || SecurityLevel::DpOnly.pcie_ever()
            || SecurityLevel::NoPcie.pcie_ever()
        {
            return TestResult::Fail("tb: dponly/nopcie admitted PCIe");
        }
        // usbonly: the dock's own link (depth 1) automatic, PCIe
        // downstream of the dock removed.
        if !SecurityLevel::UsbOnly.admits(pcie, false, 1)
            || SecurityLevel::UsbOnly.admits(pcie, true, 2)
        {
            return TestResult::Fail("tb: usbonly depth rule wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/security",
        tb_security_admission_gates_only_pcie
    );

    fn tb_authorized_write_values_follow_linux_abi() -> TestResult {
        let mut auth = DeviceAuth::default();
        if auth.authorized_str() != "0" || auth.boot_str() != "0" {
            return TestResult::Fail("tb: fresh device not unauthorized");
        }
        // Plain authorize; challenge without a key refused;
        // deauthorize refused when the domain lacks support.
        if auth.parse_authorize_write("1\n", false) != Ok(AuthorizeWrite::Authorize)
            || auth.parse_authorize_write("2", false) != Err(AuthorizeError::KeyRequired)
            || auth.parse_authorize_write("0", false)
                != Err(AuthorizeError::DeauthorizationUnsupported)
            || auth.parse_authorize_write("0", true) != Ok(AuthorizeWrite::Deauthorize)
            || auth.parse_authorize_write("3", true) != Err(AuthorizeError::InvalidValue)
        {
            return TestResult::Fail("tb: authorized write interpretation wrong");
        }
        // Stage a 32-byte hex key: 1 becomes add-key-and-authorize,
        // 2 becomes challenge. Short/non-hex keys refused, previous
        // key untouched; empty write clears.
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        if auth.write_key(key_hex).is_err() || auth.key.map(|k| k[0]) != Some(0x01) {
            return TestResult::Fail("tb: 32-byte hex key not staged");
        }
        if auth.parse_authorize_write("1", false) != Ok(AuthorizeWrite::AuthorizeWithKey)
            || auth.parse_authorize_write("2", false) != Ok(AuthorizeWrite::Challenge)
            || auth.write_key("abcd").is_ok()
            || auth.key.is_none()
            || auth.write_key("").is_err()
            || auth.key.is_some()
        {
            return TestResult::Fail("tb: key staging semantics wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/security",
        tb_authorized_write_values_follow_linux_abi
    );

    fn tb_boot_acl_full_list_semantics() -> TestResult {
        // Capacity is visible as empty slots; writes are full-list.
        let empty = BootAcl::empty(3);
        if empty.render() != ",," || empty.capacity() != 3 || empty.contains("") {
            return TestResult::Fail("tb: empty boot_acl rendering wrong");
        }
        let acl = match BootAcl::parse("uuid-a,,uuid-b\n", 3) {
            Some(acl) => acl,
            None => return TestResult::Fail("tb: full boot_acl write refused"),
        };
        if !acl.contains("uuid-a") || !acl.contains("uuid-b") || acl.contains("uuid-c") {
            return TestResult::Fail("tb: boot_acl membership wrong");
        }
        if BootAcl::parse("uuid-a", 3).is_some() || BootAcl::parse("a,b,c,d", 3).is_some() {
            return TestResult::Fail("tb: partial boot_acl write accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/security",
        tb_boot_acl_full_list_semantics
    );

    /// After a sleep, `secure` holds a device whose approval rests on
    /// a key until it is approved again; a device without a key, and
    /// the `user` level, go by the UID and keep theirs.
    fn tb_key_approval_is_held_after_sleep() -> TestResult {
        let domain = 0x5ec1;
        forget_domain(domain);
        let key = "5a".repeat(32);
        let mut held = [false; 2];
        for (level, held) in [SecurityLevel::Secure, SecurityLevel::User]
            .into_iter()
            .zip(&mut held)
        {
            set_security_level(domain, level);
            if !authorize_device(domain, 1)
                || !authorize_device(domain, 2)
                || stage_key(domain, 1, &key).is_err()
            {
                forget_domain(domain);
                return TestResult::Fail("tb: authorize or key staging refused");
            }
            hold_unproven(domain);
            *held = !admits_tunnel(domain, Protocol::Pcie, 1);
            if !admits_tunnel(domain, Protocol::Pcie, 2) || device_auth(domain, 1).key.is_none() {
                forget_domain(domain);
                return TestResult::Fail("tb: keyless approval or the key itself was dropped");
            }
            forget_domain(domain);
        }
        if held != [true, false] {
            return TestResult::Fail("tb: key approval not held exactly under secure");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/security",
        tb_key_approval_is_held_after_sleep
    );

    fn tb_authorization_enforcement_state() -> TestResult {
        // The live registry reconcile enforces: a fresh domain is
        // at the software-CM default (user), so PCIe is held until
        // authorize, DP/USB never are, and deauthorize holds it
        // again. Authorization is per (domain, route) and does
        // not survive the router leaving the topology.
        __reset_security_for_test();
        let domain = 0x5ec0;
        if security_level(domain) != SOFTWARE_CM_LEVEL
            || admits_tunnel(domain, Protocol::Pcie, 1)
            || !admits_tunnel(domain, Protocol::DisplayPort, 1)
            || !admits_tunnel(domain, Protocol::Usb3, 1)
            || device_auth(domain, 1).authorized
        {
            return TestResult::Fail("tb: fresh domain not at user default");
        }
        if !authorize_device(domain, 1)
            || !admits_tunnel(domain, Protocol::Pcie, 1)
            || admits_tunnel(domain, Protocol::Pcie, 2)
            || admits_tunnel(domain + 1, Protocol::Pcie, 1)
        {
            return TestResult::Fail("tb: authorize did not admit only that device");
        }
        deauthorize_device(domain, 1);
        if admits_tunnel(domain, Protocol::Pcie, 1) {
            return TestResult::Fail("tb: deauthorize did not hold PCIe again");
        }
        // Re-authorize, then the router leaves: prune_absent drops
        // the entry so a replacement at route 1 starts unauthorized.
        if !authorize_device(domain, 1) {
            return TestResult::Fail("tb: re-authorize refused");
        }
        prune_absent(domain, &[0, 2]);
        if admits_tunnel(domain, Protocol::Pcie, 1) || device_auth(domain, 1).authorized {
            return TestResult::Fail("tb: authorization survived router leaving");
        }
        // Unplug of a subtree root drops downstream entries too:
        // route 0x0201 is downstream of route 1.
        if !authorize_device(domain, 1) || !authorize_device(domain, 0x0201) {
            return TestResult::Fail("tb: subtree authorize refused");
        }
        forget_subtree(domain, 1);
        if admits_tunnel(domain, Protocol::Pcie, 1) || admits_tunnel(domain, Protocol::Pcie, 0x0201)
        {
            return TestResult::Fail("tb: authorization survived unplug subtree");
        }
        // Level changes take effect through the same predicate:
        // none auto-admits, dponly never admits and refuses a
        // plain authorize, usbonly admits the dock (depth 1) only.
        set_security_level(domain, SecurityLevel::None);
        if !admits_tunnel(domain, Protocol::Pcie, 1) {
            return TestResult::Fail("tb: none level did not auto-admit");
        }
        set_security_level(domain, SecurityLevel::DpOnly);
        if admits_tunnel(domain, Protocol::Pcie, 1) || authorize_device(domain, 1) {
            return TestResult::Fail("tb: dponly admitted PCIe");
        }
        set_security_level(domain, SecurityLevel::UsbOnly);
        if !admits_tunnel(domain, Protocol::Pcie, 1)
            || admits_tunnel(domain, Protocol::Pcie, 0x0201)
        {
            return TestResult::Fail("tb: usbonly depth rule not enforced");
        }
        forget_domain(domain);
        if security_level(domain) != SOFTWARE_CM_LEVEL {
            return TestResult::Fail("tb: forget_domain did not reset level");
        }
        __reset_security_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/security",
        tb_authorization_enforcement_state
    );

    fn tb_live_boot_acl_and_key_staging() -> TestResult {
        __reset_security_for_test();
        let domain = 0x5ec1;
        // Fresh domain renders the full empty list.
        if boot_acl(domain).capacity() != BOOT_ACL_CAPACITY || boot_acl(domain).contains("uuid-a") {
            return TestResult::Fail("tb: fresh boot_acl not empty full list");
        }
        // Partial write refused, previous ACL kept.
        if write_boot_acl(domain, "uuid-a") || boot_acl(domain).contains("uuid-a") {
            return TestResult::Fail("tb: partial boot_acl write accepted live");
        }
        let mut full = String::from("uuid-a");
        for _ in 1..BOOT_ACL_CAPACITY {
            full.push(',');
        }
        if !write_boot_acl(domain, &full) || !boot_acl(domain).contains("uuid-a") {
            return TestResult::Fail("tb: full boot_acl write refused live");
        }
        // Listed device auto-authorizes with boot=1; unlisted and
        // empty ids do not.
        if !apply_boot_acl(domain, 1, "uuid-a")
            || !device_auth(domain, 1).authorized
            || !device_auth(domain, 1).boot
            || apply_boot_acl(domain, 2, "uuid-b")
            || apply_boot_acl(domain, 3, "")
            || device_auth(domain, 2).authorized
        {
            return TestResult::Fail("tb: boot_acl application wrong");
        }
        // Key staging never authorizes by itself; clearing works.
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        if stage_key(domain, 2, key_hex).is_err()
            || device_auth(domain, 2).authorized
            || device_auth(domain, 2).key.is_none()
            || stage_key(domain, 2, "abcd").is_ok()
            || stage_key(domain, 2, "").is_err()
            || device_auth(domain, 2).key.is_some()
        {
            return TestResult::Fail("tb: live key staging wrong");
        }
        forget_domain(domain);
        __reset_security_for_test();
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/security",
        tb_live_boot_acl_and_key_staging
    );
}

// ── Secure-connect challenge (#3749 remainder) ──────────────
//
// Linux `tb_switch_challenge` (drivers/thunderbolt/switch.c):
// the host sends a 32-byte challenge, the device answers
// with HMAC-SHA256 over it keyed by the stored device key;
// a matching answer authorizes, anything else refuses and
// the staged key is kept for a later attempt. The MAC
// itself is the crypto layer's; this state machine owns
// nonce freshness, attempt bounding and the authorize
// decision so a replayed answer can never authorize.

/// Challenge length (Linux `TB_CHALLENGE_SIZE`).
pub const CHALLENGE_SIZE: usize = 32;
/// Failed attempts before the staged key must be re-staged.
pub const MAX_CHALLENGE_ATTEMPTS: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChallengeState {
    Idle,
    /// Challenge issued, awaiting the device answer.
    Issued {
        nonce: [u8; CHALLENGE_SIZE],
        attempts: u8,
    },
    /// Answer verified: authorized.
    Authorized,
    /// Attempts exhausted: refuse until re-staged.
    LockedOut,
}

#[derive(Clone, Debug)]
pub struct SecureConnect {
    state: ChallengeState,
}

impl Default for SecureConnect {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureConnect {
    pub const fn new() -> Self {
        Self {
            state: ChallengeState::Idle,
        }
    }

    pub fn state(&self) -> &ChallengeState {
        &self.state
    }

    /// Issue a fresh challenge. Refused from `LockedOut`
    /// (re-stage the key first) and while one is outstanding
    /// with attempts left is a re-issue with a new nonce,
    /// invalidating any captured answer to the old one.
    pub fn issue(&mut self, nonce: [u8; CHALLENGE_SIZE]) -> bool {
        match self.state {
            ChallengeState::LockedOut | ChallengeState::Authorized => false,
            ChallengeState::Idle => {
                self.state = ChallengeState::Issued { nonce, attempts: 0 };
                true
            }
            ChallengeState::Issued { attempts, .. } => {
                self.state = ChallengeState::Issued { nonce, attempts };
                true
            }
        }
    }

    /// Verify the device answer. `expected` is the MAC the
    /// crypto layer computed over the outstanding nonce with
    /// the staged key; comparison is constant-time over the
    /// 32 bytes. Returns true exactly on authorization.
    pub fn verify(
        &mut self,
        answer: &[u8; CHALLENGE_SIZE],
        expected: &[u8; CHALLENGE_SIZE],
    ) -> bool {
        let ChallengeState::Issued { attempts, .. } = self.state else {
            return false;
        };
        let mut diff = 0u8;
        for i in 0..CHALLENGE_SIZE {
            diff |= answer[i] ^ expected[i];
        }
        if diff == 0 {
            self.state = ChallengeState::Authorized;
            return true;
        }
        let attempts = attempts + 1;
        self.state = if attempts >= MAX_CHALLENGE_ATTEMPTS {
            ChallengeState::LockedOut
        } else {
            ChallengeState::Issued {
                nonce: [0; CHALLENGE_SIZE],
                attempts,
            }
        };
        false
    }

    /// Key re-staged / device left: back to idle.
    pub fn reset(&mut self) {
        self.state = ChallengeState::Idle;
    }
}

/// `tb_nvm` write admission (#3749 sysfs remainder): an NVM
/// image write is accepted only whole, sector-aligned, and
/// not while an authentication is in flight.
pub fn nvm_write_ok(len: usize, sector_size: usize, authenticating: bool) -> bool {
    !authenticating && sector_size > 0 && len > 0 && len % sector_size == 0
}

#[cfg(test)]
mod challenge_tests {
    use super::*;

    #[test]
    fn challenge_lifecycle() {
        let mut sc = SecureConnect::new();
        assert!(!sc.verify(&[0; 32], &[0; 32]));
        assert!(sc.issue([7; 32]));
        assert!(!sc.verify(&[1; 32], &[2; 32]));
        // Re-issue invalidates the old nonce, keeps attempts.
        assert!(sc.issue([8; 32]));
        assert!(sc.verify(&[2; 32], &[2; 32]));
        assert_eq!(sc.state(), &ChallengeState::Authorized);
        assert!(!sc.issue([9; 32]));
        sc.reset();
        assert!(sc.issue([1; 32]));
        for _ in 0..MAX_CHALLENGE_ATTEMPTS {
            assert!(!sc.verify(&[0; 32], &[1; 32]));
            let _ = sc.issue([3; 32]);
        }
        assert_eq!(sc.state(), &ChallengeState::LockedOut);
        assert!(!sc.issue([4; 32]));
        assert!(nvm_write_ok(4096, 512, false));
        assert!(!nvm_write_ok(4000, 512, false));
        assert!(!nvm_write_ok(4096, 512, true));
    }
}
