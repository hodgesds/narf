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
//! gated. NARF today has no authorization state at all and
//! auto-tunnels PCIe under the `_OSC` grant. This module is the
//! policy model (levels, admission, authorized/key/boot_acl parsing)
//! with fixture tests; wiring a default level into `reconcile` is a
//! separate, deliberate step, because flipping to `user` before a
//! sysfs surface exists would leave PCIe docks with no way to be
//! authorized.

use alloc::string::String;
use alloc::vec::Vec;

use super::tunnel::Protocol;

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
}
