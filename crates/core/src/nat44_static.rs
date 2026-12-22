//! Static NAT44 mappings (port forwarding): an external port of the NAT's public
//! address that always belongs to one internal endpoint.
//!
//! One table holds the static mappings of one transport protocol. The NAT
//! runtimes ask it before their own state: a packet to a static external port
//! goes to its internal endpoint, and a packet from that internal endpoint
//! leaves from the external port. The table keeps no state of its own.
//!
//! # Standards
//!
//! - RFC 8512 (`ietf-nat`), `mapping-entry` of `type` `static`: the entry
//!   names the transport protocol, the internal address and port
//!   (`internal-src-address`, `internal-src-port`) and the external port
//!   (`external-src-port`); the external address is the instance's.
//! - RFC 4787 REQ-1 and RFC 5382 REQ-1 (endpoint-independent mapping): the
//!   internal endpoint has the same external port toward every destination,
//!   so one internal endpoint has at most one static mapping.
//!
//! Deviations:
//!
//! - Single ports only (no `end-port-number`), and at most
//!   [`NAT44_STATIC_MAPPINGS_MAX`] entries for one protocol.
//! - A static mapping keeps no state for the flows that use it, so it is
//!   open to every outside endpoint whatever the filtering mode is, it never
//!   expires, and it is outside the per-host limits. With a forward firewall
//!   the firewall still judges every packet.
//! - For TCP that means no connection state either (RFC 5382 REQ-2 to REQ-5):
//!   every segment to or from a static mapping is translated whatever its
//!   flags, an inbound SYN is never held, and the limit on inbound sessions
//!   from one remote address does not apply.
//! - Putting in a static mapping whose external port a mapping holds, live or
//!   expired, needs that protocol's NAT state flushed first.
//! - A mapping the static mapping's internal endpoint already has on another
//!   port stays until it idles out: until then packets to that port still
//!   reach the endpoint, while its own packets leave from the static port.
//!   What the endpoint had open through the old port (a TCP connection) is
//!   therefore lost when the static mapping is put in.

use crate::Ipv4Address;

/// The most static mappings one protocol's table holds.
pub const NAT44_STATIC_MAPPINGS_MAX: usize = 64;

/// One static mapping: `external_port` of the NAT's public address belongs to
/// `internal_address`:`internal_port`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Nat44StaticMapping {
    pub internal_address: Ipv4Address,
    pub internal_port: u16,
    pub external_port: u16,
}

impl Nat44StaticMapping {
    const NONE: Self = Self {
        internal_address: Ipv4Address::from_octets([0; 4]),
        internal_port: 0,
        external_port: 0,
    };
}

/// Why a list of static mappings is not a table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Nat44StaticMappingsError {
    /// More than [`NAT44_STATIC_MAPPINGS_MAX`] entries.
    TooMany,
    /// An entry has port 0.
    PortZero,
    /// Two entries have the same external port.
    ExternalPortTwice(u16),
    /// Two entries have the same internal endpoint.
    InternalEndpointTwice(Ipv4Address, u16),
}

/// The static mappings of one transport protocol.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Nat44StaticMappings {
    /// In the order of their external ports.
    by_external: [Nat44StaticMapping; NAT44_STATIC_MAPPINGS_MAX],
    /// In the order of their internal endpoints.
    by_internal: [Nat44StaticMapping; NAT44_STATIC_MAPPINGS_MAX],
    len: usize,
}

impl std::fmt::Debug for Nat44StaticMappings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_list().entries(self.iter()).finish()
    }
}

impl Default for Nat44StaticMappings {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl Nat44StaticMappings {
    /// No static mapping.
    pub const EMPTY: Self = Self {
        by_external: [Nat44StaticMapping::NONE; NAT44_STATIC_MAPPINGS_MAX],
        by_internal: [Nat44StaticMapping::NONE; NAT44_STATIC_MAPPINGS_MAX],
        len: 0,
    };

    /// The table of `mappings`, in any order.
    ///
    /// # Errors
    ///
    /// When there are too many, a port is 0, or an external port or an
    /// internal endpoint is given twice.
    pub fn new(mappings: &[Nat44StaticMapping]) -> Result<Self, Nat44StaticMappingsError> {
        if mappings.len() > NAT44_STATIC_MAPPINGS_MAX {
            return Err(Nat44StaticMappingsError::TooMany);
        }
        let mut table = Self::EMPTY;
        table.len = mappings.len();
        for mapping in mappings {
            if mapping.internal_port == 0 || mapping.external_port == 0 {
                return Err(Nat44StaticMappingsError::PortZero);
            }
        }
        table.by_external[..mappings.len()].copy_from_slice(mappings);
        table.by_internal[..mappings.len()].copy_from_slice(mappings);
        let len = table.len;
        table.by_external[..len].sort_unstable_by_key(|m| m.external_port);
        table.by_internal[..len].sort_unstable_by_key(|m| (m.internal_address, m.internal_port));
        for pair in table.by_external[..len].windows(2) {
            if pair[0].external_port == pair[1].external_port {
                return Err(Nat44StaticMappingsError::ExternalPortTwice(
                    pair[0].external_port,
                ));
            }
        }
        for pair in table.by_internal[..len].windows(2) {
            if (pair[0].internal_address, pair[0].internal_port)
                == (pair[1].internal_address, pair[1].internal_port)
            {
                return Err(Nat44StaticMappingsError::InternalEndpointTwice(
                    pair[0].internal_address,
                    pair[0].internal_port,
                ));
            }
        }
        Ok(table)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The mappings, in the order of their external ports.
    pub fn iter(&self) -> impl Iterator<Item = Nat44StaticMapping> + '_ {
        self.by_external[..self.len].iter().copied()
    }

    /// The mapping `external_port` belongs to.
    #[must_use]
    pub fn by_external_port(&self, external_port: u16) -> Option<Nat44StaticMapping> {
        if self.len == 0 {
            return None;
        }
        let entries = &self.by_external[..self.len];
        entries
            .binary_search_by_key(&external_port, |m| m.external_port)
            .ok()
            .map(|index| entries[index])
    }

    /// The mapping of the internal endpoint.
    #[must_use]
    pub fn by_internal_endpoint(
        &self,
        internal_address: Ipv4Address,
        internal_port: u16,
    ) -> Option<Nat44StaticMapping> {
        if self.len == 0 {
            return None;
        }
        let entries = &self.by_internal[..self.len];
        entries
            .binary_search_by_key(&(internal_address, internal_port), |m| {
                (m.internal_address, m.internal_port)
            })
            .ok()
            .map(|index| entries[index])
    }

    /// Whether `external_port` is a static mapping's: no other mapping gets it.
    #[must_use]
    pub fn reserves(&self, external_port: u16) -> bool {
        self.by_external_port(external_port).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Ipv4Address = Ipv4Address::from_octets([192, 168, 0, 10]);
    const OTHER: Ipv4Address = Ipv4Address::from_octets([192, 168, 0, 11]);

    fn mapping(
        internal_address: Ipv4Address,
        internal_port: u16,
        external_port: u16,
    ) -> Nat44StaticMapping {
        Nat44StaticMapping {
            internal_address,
            internal_port,
            external_port,
        }
    }

    #[test]
    fn a_mapping_is_found_by_its_external_port_and_by_its_internal_endpoint() {
        let table = Nat44StaticMappings::new(&[
            mapping(HOST, 8443, 443),
            mapping(OTHER, 53, 5353),
            mapping(HOST, 80, 80),
        ])
        .unwrap();
        assert_eq!(table.len(), 3);
        assert_eq!(table.by_external_port(443), Some(mapping(HOST, 8443, 443)));
        assert_eq!(table.by_external_port(8443), None);
        assert_eq!(
            table.by_internal_endpoint(HOST, 8443),
            Some(mapping(HOST, 8443, 443))
        );
        assert_eq!(table.by_internal_endpoint(OTHER, 8443), None);
        assert_eq!(table.by_internal_endpoint(HOST, 443), None);
        assert!(table.reserves(80) && table.reserves(5353) && !table.reserves(53));
        let ports: Vec<u16> = table.iter().map(|m| m.external_port).collect();
        assert_eq!(ports, [80, 443, 5353]);
    }

    #[test]
    fn the_empty_table_has_nothing() {
        let table = Nat44StaticMappings::EMPTY;
        assert!(table.is_empty());
        assert_eq!(table.by_external_port(80), None);
        assert_eq!(table.by_internal_endpoint(HOST, 80), None);
        assert_eq!(Nat44StaticMappings::new(&[]), Ok(table));
    }

    #[test]
    fn lists_that_are_no_table_are_refused() {
        assert_eq!(
            Nat44StaticMappings::new(&[mapping(HOST, 80, 80), mapping(OTHER, 80, 80)]),
            Err(Nat44StaticMappingsError::ExternalPortTwice(80))
        );
        // One internal endpoint has one external port (endpoint-independent
        // mapping).
        assert_eq!(
            Nat44StaticMappings::new(&[mapping(HOST, 80, 80), mapping(HOST, 80, 8080)]),
            Err(Nat44StaticMappingsError::InternalEndpointTwice(HOST, 80))
        );
        assert_eq!(
            Nat44StaticMappings::new(&[mapping(HOST, 0, 80)]),
            Err(Nat44StaticMappingsError::PortZero)
        );
        assert_eq!(
            Nat44StaticMappings::new(&[mapping(HOST, 80, 0)]),
            Err(Nat44StaticMappingsError::PortZero)
        );
        let many: Vec<_> = (1..=65).map(|port| mapping(HOST, port, port)).collect();
        assert_eq!(
            Nat44StaticMappings::new(&many),
            Err(Nat44StaticMappingsError::TooMany)
        );
        assert!(Nat44StaticMappings::new(&many[..64]).is_ok());
    }
}
