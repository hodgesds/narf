// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SCMI provider registration and channel allocation
//! (issue #1051).
//!
//! Transport framing, the base protocol and the clock /
//! power / performance / sensor / voltage message codecs
//! landed earlier; this module is the layer that decides
//! what gets registered where: which protocols the firmware
//! actually offers (from the base-protocol discovery
//! response), which mailbox channel each protocol binds to,
//! and which notifications may be subscribed. Registering a
//! provider for a protocol the firmware does not implement
//! would publish clocks/domains that fail every operation,
//! so discovery gates registration here, in one place.

/// SCMI protocol identifiers (Arm SCMI spec, protocol IDs).
pub mod protocol_id {
    pub const BASE: u8 = 0x10;
    pub const POWER_DOMAIN: u8 = 0x11;
    pub const SYSTEM_POWER: u8 = 0x12;
    pub const PERFORMANCE: u8 = 0x13;
    pub const CLOCK: u8 = 0x14;
    pub const SENSOR: u8 = 0x15;
    pub const RESET_DOMAIN: u8 = 0x16;
    pub const VOLTAGE_DOMAIN: u8 = 0x17;
    pub const POWER_CAP: u8 = 0x18;
    pub const PIN_CONTROL: u8 = 0x19;
}

/// The framework a protocol's provider registers into.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    Clock,
    PowerDomain,
    Performance,
    Sensor,
    VoltageDomain,
    ResetDomain,
    /// Protocols with codecs but no framework consumer yet:
    /// discovered and recorded, never registered.
    Unregistered,
}

pub fn provider_kind(protocol: u8) -> ProviderKind {
    match protocol {
        protocol_id::CLOCK => ProviderKind::Clock,
        protocol_id::POWER_DOMAIN => ProviderKind::PowerDomain,
        protocol_id::PERFORMANCE => ProviderKind::Performance,
        protocol_id::SENSOR => ProviderKind::Sensor,
        protocol_id::VOLTAGE_DOMAIN => ProviderKind::VoltageDomain,
        protocol_id::RESET_DOMAIN => ProviderKind::ResetDomain,
        _ => ProviderKind::Unregistered,
    }
}

/// Why a registration or channel decision was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProviderError {
    /// The firmware did not list this protocol in its base
    /// discovery response.
    NotOffered,
    /// A provider for this protocol is already registered;
    /// a second registration would publish duplicate clocks
    /// or domains.
    AlreadyRegistered,
    /// No mailbox channel is free, or the channel index is
    /// outside the platform's channel count.
    NoChannel,
    /// The channel is already bound to another protocol and
    /// sharing was not declared for it.
    ChannelBusy,
    /// Notification subscription for a protocol that has no
    /// notification messages, or before registration.
    NotificationUnsupported,
}

/// Discovery result: the protocol list from the base
/// protocol's PROTOCOL_LIST response, plus the agent count
/// the firmware reports. The base protocol itself is always
/// present and is not a registrable provider.
#[derive(Clone, Debug)]
pub struct Discovery {
    offered: [bool; 256],
    pub agent_count: u32,
}

impl Discovery {
    pub fn new(protocols: &[u8], agent_count: u32) -> Self {
        let mut offered = [false; 256];
        offered[protocol_id::BASE as usize] = true;
        for &protocol in protocols {
            offered[protocol as usize] = true;
        }
        Self {
            offered,
            agent_count,
        }
    }

    pub fn offers(&self, protocol: u8) -> bool {
        self.offered[protocol as usize]
    }

    /// Registrable providers the firmware offers, in
    /// protocol-ID order so registration order is
    /// deterministic: power and voltage before clock and
    /// performance, because clock providers may depend on
    /// their domains existing. The caller registers in
    /// exactly this order.
    pub fn registration_plan(&self, out: &mut [u8]) -> usize {
        const ORDER: [u8; 6] = [
            protocol_id::POWER_DOMAIN,
            protocol_id::VOLTAGE_DOMAIN,
            protocol_id::RESET_DOMAIN,
            protocol_id::CLOCK,
            protocol_id::PERFORMANCE,
            protocol_id::SENSOR,
        ];
        let mut count = 0;
        for protocol in ORDER {
            if self.offers(protocol) && count < out.len() {
                out[count] = protocol;
                count += 1;
            }
        }
        count
    }
}

/// Mailbox channel allocation. Platforms describe one
/// channel per protocol or a single shared channel; a
/// channel declared shared may carry several protocols, an
/// unshared channel binds exactly one. The base protocol
/// always binds first so discovery can run before any
/// provider exists.
#[derive(Clone, Debug)]
pub struct ChannelAllocator {
    channel_count: usize,
    shared: [bool; 16],
    bound_protocol: [Option<u8>; 16],
}

impl ChannelAllocator {
    pub const MAX_CHANNELS: usize = 16;

    pub fn new(channel_count: usize, shared_mask: u32) -> Option<Self> {
        if channel_count == 0 || channel_count > Self::MAX_CHANNELS {
            return None;
        }
        let mut shared = [false; 16];
        for (i, flag) in shared.iter_mut().enumerate().take(channel_count) {
            *flag = shared_mask & (1u32 << i) != 0;
        }
        Some(Self {
            channel_count,
            shared,
            bound_protocol: [None; 16],
        })
    }

    /// Bind a protocol to a specific channel (the platform
    /// description names it). Refused when the channel is
    /// out of range, or busy with another protocol and not
    /// declared shared.
    pub fn bind(&mut self, protocol: u8, channel: usize) -> Result<(), ProviderError> {
        if channel >= self.channel_count {
            return Err(ProviderError::NoChannel);
        }
        match self.bound_protocol[channel] {
            None => {
                self.bound_protocol[channel] = Some(protocol);
                Ok(())
            }
            Some(existing) if existing == protocol => Ok(()),
            Some(_) if self.shared[channel] => Ok(()),
            Some(_) => Err(ProviderError::ChannelBusy),
        }
    }

    /// Allocate the lowest channel that can take the
    /// protocol: an unbound channel, or a shared one.
    pub fn allocate(&mut self, protocol: u8) -> Result<usize, ProviderError> {
        for channel in 0..self.channel_count {
            if self.bind(protocol, channel).is_ok() {
                return Ok(channel);
            }
        }
        Err(ProviderError::NoChannel)
    }

    pub fn channel_of(&self, protocol: u8) -> Option<usize> {
        // Shared channels record only the first binder; the
        // allocation table is authoritative for unshared
        // bindings, and shared-channel protocols resolve to
        // the shared channel they were allocated on by the
        // caller's record. This lookup covers the unshared
        // case exactly.
        self.bound_protocol
            .iter()
            .take(self.channel_count)
            .position(|bound| *bound == Some(protocol))
    }
}

/// Provider registry: discovery-gated, one provider per
/// protocol, notifications only where the protocol defines
/// them and only after registration.
#[derive(Clone, Debug)]
pub struct ProviderRegistry {
    discovery: Discovery,
    registered: [bool; 256],
    notifications: [bool; 256],
}

impl ProviderRegistry {
    pub fn new(discovery: Discovery) -> Self {
        Self {
            discovery,
            registered: [false; 256],
            notifications: [false; 256],
        }
    }

    pub fn register(&mut self, protocol: u8) -> Result<ProviderKind, ProviderError> {
        if !self.discovery.offers(protocol) {
            return Err(ProviderError::NotOffered);
        }
        if provider_kind(protocol) == ProviderKind::Unregistered {
            return Err(ProviderError::NotOffered);
        }
        if self.registered[protocol as usize] {
            return Err(ProviderError::AlreadyRegistered);
        }
        self.registered[protocol as usize] = true;
        Ok(provider_kind(protocol))
    }

    pub fn is_registered(&self, protocol: u8) -> bool {
        self.registered[protocol as usize]
    }

    /// Protocols that define notification messages the
    /// consumer may subscribe to (clock rate-change, power
    /// state-change, sensor trip-point, performance limit).
    pub fn supports_notifications(protocol: u8) -> bool {
        matches!(
            protocol,
            protocol_id::CLOCK
                | protocol_id::POWER_DOMAIN
                | protocol_id::PERFORMANCE
                | protocol_id::SENSOR
        )
    }

    pub fn subscribe_notifications(&mut self, protocol: u8) -> Result<(), ProviderError> {
        if !Self::supports_notifications(protocol) || !self.is_registered(protocol) {
            return Err(ProviderError::NotificationUnsupported);
        }
        self.notifications[protocol as usize] = true;
        Ok(())
    }

    pub fn notifications_subscribed(&self, protocol: u8) -> bool {
        self.notifications[protocol as usize]
    }

    /// Deregister on teardown: notifications die with the
    /// provider so a stale subscription can never deliver
    /// into a freed consumer.
    pub fn deregister(&mut self, protocol: u8) {
        self.registered[protocol as usize] = false;
        self.notifications[protocol as usize] = false;
    }
}

/// Agent identity check: SCMI agents are firmware-assigned;
/// an agent ID at or beyond the discovered agent count is
/// not this OS and must not be used to address messages.
pub fn agent_id_valid(discovery: &Discovery, agent_id: u32) -> bool {
    agent_id < discovery.agent_count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_gates_registration() {
        let discovery = Discovery::new(
            &[
                protocol_id::CLOCK,
                protocol_id::POWER_DOMAIN,
                protocol_id::SYSTEM_POWER,
            ],
            2,
        );
        assert!(discovery.offers(protocol_id::BASE));
        let mut plan = [0u8; 6];
        let count = discovery.registration_plan(&mut plan);
        // Power before clock; system-power has no provider.
        assert_eq!(
            &plan[..count],
            &[protocol_id::POWER_DOMAIN, protocol_id::CLOCK]
        );

        let mut registry = ProviderRegistry::new(discovery);
        assert_eq!(
            registry.register(protocol_id::CLOCK),
            Ok(ProviderKind::Clock)
        );
        assert_eq!(
            registry.register(protocol_id::CLOCK),
            Err(ProviderError::AlreadyRegistered)
        );
        assert_eq!(
            registry.register(protocol_id::SENSOR),
            Err(ProviderError::NotOffered)
        );
        assert_eq!(
            registry.register(protocol_id::SYSTEM_POWER),
            Err(ProviderError::NotOffered)
        );
    }

    #[test]
    fn channel_allocation_and_sharing() {
        let mut alloc = ChannelAllocator::new(2, 0).unwrap();
        assert_eq!(alloc.allocate(protocol_id::BASE), Ok(0));
        assert_eq!(alloc.allocate(protocol_id::CLOCK), Ok(1));
        assert_eq!(
            alloc.allocate(protocol_id::SENSOR),
            Err(ProviderError::NoChannel)
        );
        assert_eq!(
            alloc.bind(protocol_id::SENSOR, 0),
            Err(ProviderError::ChannelBusy)
        );
        assert_eq!(alloc.channel_of(protocol_id::CLOCK), Some(1));

        let mut shared = ChannelAllocator::new(1, 0b1).unwrap();
        assert_eq!(shared.allocate(protocol_id::BASE), Ok(0));
        assert_eq!(shared.allocate(protocol_id::CLOCK), Ok(0));
        assert!(ChannelAllocator::new(0, 0).is_none());
    }

    #[test]
    fn notifications_follow_registration() {
        let discovery = Discovery::new(&[protocol_id::CLOCK, protocol_id::VOLTAGE_DOMAIN], 1);
        let mut registry = ProviderRegistry::new(discovery.clone());
        assert_eq!(
            registry.subscribe_notifications(protocol_id::CLOCK),
            Err(ProviderError::NotificationUnsupported)
        );
        registry.register(protocol_id::CLOCK).unwrap();
        registry.register(protocol_id::VOLTAGE_DOMAIN).unwrap();
        assert!(registry.subscribe_notifications(protocol_id::CLOCK).is_ok());
        assert_eq!(
            registry.subscribe_notifications(protocol_id::VOLTAGE_DOMAIN),
            Err(ProviderError::NotificationUnsupported)
        );
        registry.deregister(protocol_id::CLOCK);
        assert!(!registry.notifications_subscribed(protocol_id::CLOCK));

        assert!(agent_id_valid(&discovery, 0));
        assert!(!agent_id_valid(&discovery, 1));
    }
}
