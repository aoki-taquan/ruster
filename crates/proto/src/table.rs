//! The four tables of the skeleton and how their entries look on the wire.
//!
//! See `docs/design/tables.md` and `docs/design/control-protocol.md`. A change is one
//! CBOR map with one pair: the instance identifier and the new value, or `null` to
//! delete. An iPATCH body is a sequence of such maps.
//!
//! ```text
//! { [SID, key...]: { delta-SID: leaf, ... } }      add or replace
//! { [SID, key...]: null }                          delete
//! ```
//!
//! Inside a value, members are keyed by their SID minus the SID of the entry, as in
//! RFC 9254. Addresses, prefixes and MAC addresses are text, as YANG types them. An
//! address is IPv4 or IPv6 (`inet:ip-address`); a prefix length is checked against its
//! family, and a next hop must be of the route's family. A route's next hops all name
//! their outgoing interface, or all give only an address (a gateway that ribd
//! resolves, as RFC 8349's `next-hop-address` without `outgoing-interface`).
//!
//! # Standards
//!
//! - RFC 9254: the YANG-to-CBOR encoding (SID keys, delta SIDs inside an entry,
//!   instance identifiers as an array of the SID and the keys).
//! - draft-ietf-core-comi-21: a change maps an instance identifier to the
//!   new value, or to `null` to delete.
//! - RFC 8343 (`ietf-interfaces`) and RFC 8344 (`ietf-ip`): the interface and address
//!   entries follow their leaves (enabled, phys-address, mtu, prefix-length).
//! - RFC 8529 (`ietf-network-instance`): an interface names its VRF with
//!   `bind-ni-name`; `default` when left out.
//! - `draft-ietf-netmod-sub-intf-vlan-model`: a sub-interface names its
//!   `parent-interface` and the VLAN ID of its outer 802.1Q tag.
//! - IEEE 802.1Qcp (`ieee802-dot1q-bridge`): a bridge's ageing time (10 to 1000000
//!   seconds), an interface's `bridge-port/bridge-name`, and the static entries of the
//!   filtering database; here in the tables of `ruster-bridge`.
//! - RFC 5952 section 4: an IPv6 address is accepted only in its canonical text, so
//!   one address is one key.
//!
//! Deviations: the route, neighbor, punt and bridge tables and the source values (what a
//! daemon writes to confd, each with a lifetime) are ruster's own models, and the SIDs are
//! local (see [`crate::sid`]).

use std::fmt;
use std::net::IpAddr;

use crate::cbor::{DecodeError, Decoder, Encoder, Kind};
use crate::sid;

/// The smallest IPv4 MTU (RFC 791, the `ietf-ip` range).
pub const MIN_MTU: u16 = 68;
/// The largest MTU of an interface: what the FE's buffers for whole frames hold.
pub const MAX_MTU: u16 = 9_216;

/// The key of one entry: which table, and which row.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    Interface {
        name: String,
    },
    Address {
        interface: String,
        address: IpAddr,
    },
    Route {
        vrf: String,
        prefix: IpAddr,
        len: u8,
    },
    Neighbor {
        interface: String,
        address: IpAddr,
    },
    /// The NAT of a VRF (one per VRF).
    Nat {
        vrf: String,
    },
    /// How the forward firewall of a VRF filters (one per VRF).
    FirewallPolicy {
        vrf: String,
    },
    /// The rate limits of the ICMP errors the FE generates (one, `default`).
    IcmpErrors {
        vrf: String,
    },
    /// One forward firewall rule of a VRF; lower ids are matched first.
    FirewallRule {
        vrf: String,
        id: u32,
    },
    /// One static mapping (port forwarding) of the NAT of a VRF.
    NatMapping {
        vrf: String,
        index: u32,
    },
    /// One class of traffic to the router or to the control side (`ruster-punt`,
    /// one table for the whole FE).
    Punt {
        class: String,
    },
    /// The PPPoE session a source of kind `pppoe` found (`ruster-source`, written
    /// to confd); one per source, keyed by the source's name.
    SourcePppoe {
        source: String,
    },
    /// The IPv4 address a source found (by IPCP or DHCP); one per source.
    SourceIpv4 {
        source: String,
    },
    /// The IPv6 prefix delegated to a source (DHCPv6 IA_PD); one per source.
    SourcePrefix {
        source: String,
    },
    /// The IPv6 address a source found (DHCPv6 IA_NA); one per source.
    SourceIpv6 {
        source: String,
    },
    /// The DNS servers a source found (DHCP, DHCPv6 or IPCP); one list per source.
    SourceDns {
        source: String,
    },
    /// A bridge (`ruster-bridge`). The interface of the same name, when there is
    /// one, is the bridge's own interface (its IRB).
    Bridge {
        name: String,
    },
    /// The bridge an interface is a member of; one per interface.
    BridgePort {
        interface: String,
    },
    /// A static entry of a bridge's MAC address table.
    BridgeMac {
        bridge: String,
        mac: [u8; 6],
    },
    /// An address bridge `bridge` learned (state the FE keeps: no writer writes it;
    /// its value is a [`Value::BridgeMac`]). For a routing daemon that advertises
    /// the router's addresses (EVPN, RFC 7432 section 9.1).
    BridgeLearned {
        bridge: String,
        mac: [u8; 6],
    },
    /// An EtherIP interface (`ruster-if-tunnel`, RFC 3378): the interface of this
    /// name carries its frames inside IP. It is only a bridge member.
    EtherIp {
        interface: String,
    },
    /// A VXLAN interface (`ruster-if-vxlan`, RFC 7348): the interface of this name
    /// carries its frames in UDP. It is only a bridge member.
    Vxlan {
        interface: String,
    },
    /// An SRv6 L2 interface (RFC 8986 H.Encaps.L2 and End.DX2): the interface of
    /// this name carries its frames over SRv6. It is only a bridge member.
    Srv6L2 {
        interface: String,
    },
    /// An interface that carries EVPN over SRv6 (`ruster-if-srv6-evpn`): a bridge
    /// member whose remote ends come from the EVPN tables.
    Srv6Evpn {
        interface: String,
    },
    /// The counters of the router's SRv6 SID `prefix/len` (RFC 8986 section 6).
    /// State the FE keeps, not configuration: no writer writes it.
    Srv6SidCounters {
        prefix: std::net::Ipv6Addr,
        len: u8,
    },
    /// One of the FE's counts: `name` in `group` (`drop` and a reason, `firewall`
    /// and what it counts). State the FE keeps, not configuration: no writer
    /// writes it.
    Counter {
        group: String,
        name: String,
    },
    /// A remote address of the EVPN VNI `vni` (RFC 7432 section 9.2.2, RFC 8365):
    /// frames to it go to the VTEP of its [`Value::EvpnMac`].
    EvpnMac {
        vni: u32,
        mac: [u8; 6],
    },
    /// VTEP `vtep` takes the flooded frames of the EVPN VNI `vni` (RFC 7432 section
    /// 11, ingress replication). Its value is [`Value::EvpnFlood`].
    EvpnFlood {
        vni: u32,
        vtep: IpAddr,
    },
    /// A remote host's address `address` in the EVPN VNI `vni` (RFC 7432 MAC/IP
    /// route with an IP): the bridge answers ARP and ND for it (RFC 9161). Its value
    /// is [`Value::EvpnNeighbor`].
    EvpnNeighbor {
        vni: u32,
        address: IpAddr,
    },
}

/// Whether `word` can be a counter's group or name: 1 to 64 letters, digits, `-`
/// and `_`.
fn counter_word(word: &str) -> bool {
    (1..=64).contains(&word.len())
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// What an interface lowers the MSS of TCP connections to (`ruster-if-ip`
/// `tcp-mss`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TcpMss {
    /// Not lowered.
    #[default]
    Off,
    /// To what the interface carries, less the IP and TCP headers.
    Auto,
    /// To this for IPv4, and 20 less for IPv6. Never 0.
    Limit(u16),
}

/// The value of one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Interface {
        enabled: bool,
        mac: [u8; 6],
        mtu: u16,
        /// The VRF (`ietf-network-instance` `bind-ni-name`) the interface belongs to;
        /// [`DEFAULT_VRF`] when not given.
        vrf: String,
        /// For a VLAN sub-interface, its parent and VLAN ID.
        vlan: Option<Vlan>,
        /// For an IPv4 in IPv6 tunnel, its outer addresses.
        tunnel: Option<Tunnel>,
        /// For a PPPoE session, where it runs.
        pppoe: Option<Pppoe>,
        /// Whether the MSS of the TCP connections opened through it is lowered.
        tcp_mss: TcpMss,
    },
    Address {
        prefix_len: u8,
    },
    Route(RouteAction),
    Neighbor {
        mac: [u8; 6],
    },
    Nat(Nat),
    /// ICMPv4 errors at most one per `ipv4_interval_ms` per egress and kind; ICMPv6
    /// errors `ipv6_burst` at once and one more every `ipv6_interval_ms`.
    IcmpErrors {
        ipv4_interval_ms: u32,
        ipv6_burst: u32,
        ipv6_interval_ms: u32,
    },
    /// Which outside endpoints may reach an inside endpoint with a flow out, where
    /// no rule decides. Left out of the message when it is the default.
    FirewallPolicy {
        filtering: NatFiltering,
        /// The interfaces outside the network the firewall guards (RFC 6092's
        /// exterior), by name.
        outside: Vec<String>,
    },
    FirewallRule(FirewallRule),
    NatMapping(NatMapping),
    Punt(PuntClass),
    /// A PPPoE session: its ID, the access concentrator's MAC address and the most
    /// the peer takes in one PPP frame; valid for `lifetime` seconds from when it
    /// arrives.
    SourcePppoe {
        session: u16,
        peer: [u8; 6],
        mtu: u16,
        lifetime: u32,
    },
    /// An IPv4 address and prefix length, valid for `lifetime` seconds from when it
    /// arrives.
    SourceIpv4 {
        address: std::net::Ipv4Addr,
        prefix_len: u8,
        lifetime: u32,
    },
    /// A delegated prefix (no bits set after its length) and the preferred and
    /// valid lifetimes the delegating router gave it, in seconds (RFC 8415 section
    /// 21.22); valid for `lifetime` seconds from when it arrives.
    SourcePrefix {
        prefix: std::net::Ipv6Addr,
        prefix_len: u8,
        preferred: u32,
        valid: u32,
        lifetime: u32,
    },
    /// An IPv6 address and prefix length, valid for `lifetime` seconds from when it
    /// arrives.
    SourceIpv6 {
        address: std::net::Ipv6Addr,
        prefix_len: u8,
        lifetime: u32,
    },
    /// 1 to [`SOURCE_DNS_MAX`] DNS servers, IPv4 or IPv6, valid for `lifetime`
    /// seconds from when they arrive.
    SourceDns {
        servers: Vec<IpAddr>,
        lifetime: u32,
    },
    /// A bridge: a learned address not seen for `aging_s` seconds is no longer used
    /// (IEEE 802.1Q 8.8.3: 10 to 1000000, 300 recommended), and at most
    /// `max_learned` addresses are learned.
    Bridge {
        aging_s: u32,
        max_learned: u32,
    },
    /// The interface is a member of bridge `bridge`.
    BridgePort {
        bridge: String,
    },
    /// The address is on member `interface` (behind remote VTEP `vtep`, on a
    /// VXLAN member).
    BridgeMac {
        interface: String,
        vtep: Option<IpAddr>,
    },
    /// EtherIP from the router's address `local` to `remote` (the same family),
    /// routed in the default VRF.
    EtherIp {
        local: IpAddr,
        remote: IpAddr,
    },
    /// VXLAN network `vni` (1 to 16777215) from the router's address `local` to the
    /// remote VTEPs `remotes` (at most 64, the same family; none when EVPN gives
    /// them), routed in the default VRF.
    Vxlan {
        vni: u32,
        local: IpAddr,
        remotes: Vec<IpAddr>,
        /// The UDP port, sent to and received on (RFC 7348 section 5: 4789 by
        /// default, [`VXLAN_PORT`]).
        port: u16,
        /// The VRF the outer packets are routed in and arrive in ([`DEFAULT_VRF`]
        /// when not given).
        underlay_vrf: String,
    },
    /// The packets and bytes the SID handled since the FE started or the SID came.
    Srv6SidCounters {
        packets: u64,
        bytes: u64,
    },
    /// A count since the FE started, or what a table holds now.
    Counter(u64),
    /// The VTEP behind which an EVPN remote address is.
    EvpnMac {
        vtep: IpAddr,
    },
    /// The VTEP of the key takes the VNI's flooded frames.
    EvpnFlood,
    /// The MAC address of an EVPN remote host's address, and whether the host is a
    /// router (the R flag of a Neighbor Advertisement for it, RFC 9161 section 3.3).
    EvpnNeighbor {
        mac: [u8; 6],
        router: bool,
    },
    /// EVPN over SRv6 in the routing daemon's VNI `vni`: packets to the router's
    /// End.DT2U SID `unicast` and End.DT2M SID `multicast` bring frames in; frames
    /// leave from `source` to the remote SIDs of the EVPN tables. Routed in the
    /// default VRF.
    Srv6Evpn {
        source: std::net::Ipv6Addr,
        vni: u32,
        unicast: std::net::Ipv6Addr,
        multicast: std::net::Ipv6Addr,
    },
    /// Frames leave wrapped from `source` toward `segments` (the first first;
    /// H.Encaps.L2, or H.Encaps.L2.Red with `reduced`), and packets to the
    /// router's End.DX2 SID `sid` bring frames in. Routed in the default VRF.
    Srv6L2 {
        source: std::net::Ipv6Addr,
        sid: std::net::Ipv6Addr,
        segments: Vec<std::net::Ipv6Addr>,
        reduced: bool,
    },
}

/// The range of a bridge's ageing time, in seconds (IEEE 802.1Q 8.8.3).
pub const BRIDGE_AGING_RANGE: std::ops::RangeInclusive<u32> = 10..=1_000_000;

/// VXLAN's UDP port (IANA, RFC 7348 section 5).
pub const VXLAN_PORT: u16 = 4789;

/// Whether `a` can be an end of an EtherIP or VXLAN tunnel: a unicast address, not
/// IPv6 link-local (it names no interface) nor IPv4-mapped.
fn tunnel_end(a: IpAddr) -> bool {
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast())
        && match a {
            IpAddr::V4(v4) => !v4.is_broadcast(),
            IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
        }
}

/// The largest VXLAN network identifier (24 bits).
pub const VXLAN_VNI_MAX: u32 = 0x00ff_ffff;

/// The most DNS servers one source sends.
pub const SOURCE_DNS_MAX: usize = 8;

/// One class of `ruster-punt`: frames that match go to `destination`, at most
/// `rate` per second and `burst` at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PuntClass {
    pub matches: PuntMatch,
    /// Only frames that came in on this interface; any interface when `None`.
    pub interface: Option<String>,
    pub destination: PuntDestination,
    /// Packets per second, at least 1.
    pub rate: u32,
    /// Packets that may go at once, at least 1.
    pub burst: u32,
}

/// What a punt class matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PuntMatch {
    /// A fixed kind of traffic.
    Kind(PuntKind),
    /// IP packets of `protocol` (either family), and for TCP and UDP only the
    /// destination ports `first..=last` when given.
    Ip {
        protocol: u8,
        ports: Option<(u16, u16)>,
    },
}

/// The fixed kinds of traffic a punt class can match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PuntKind {
    /// ARP (RFC 826).
    Arp,
    /// IPv6 Neighbor Discovery (RFC 4861).
    Nd,
    /// PPPoE Discovery frames (RFC 2516 section 5, Ethernet type 0x8863).
    PppoeDiscovery,
    /// PPP control protocols in PPPoE session frames (RFC 1661 section 2: protocol
    /// numbers from 0x8000, such as LCP, PAP, CHAP, IPCP and IPv6CP).
    PppControl,
    /// To the kernel: ICMP and ICMPv6 errors.
    IcmpError,
    /// Other ICMP and ICMPv6.
    Icmp,
    /// TCP SYNs that open a connection.
    TcpSyn,
    /// Other TCP.
    Tcp,
    Udp,
    /// Anything else.
    Other,
    /// IS-IS PDUs (ISO 10589): LLC frames with DSAP and SSAP 0xFE to AllL1ISs
    /// 01-80-C2-00-00-14, AllL2ISs 01-80-C2-00-00-15 or AllISs 09-00-2B-00-00-05.
    Isis,
    /// OSPF (IP protocol 89, RFC 2328 and RFC 5340) to AllSPFRouters or
    /// AllDRouters (224.0.0.5, 224.0.0.6, ff02::5, ff02::6), or to an address of
    /// the router.
    Ospf,
}

impl PuntKind {
    pub const ALL: [Self; 12] = [
        Self::Arp,
        Self::Nd,
        Self::PppoeDiscovery,
        Self::PppControl,
        Self::IcmpError,
        Self::Icmp,
        Self::TcpSyn,
        Self::Tcp,
        Self::Udp,
        Self::Other,
        Self::Isis,
        Self::Ospf,
    ];

    /// The name on the wire.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Arp => "arp",
            Self::Nd => "nd",
            Self::PppoeDiscovery => "pppoe-discovery",
            Self::PppControl => "ppp-control",
            Self::IcmpError => "icmp-error",
            Self::Icmp => "icmp",
            Self::TcpSyn => "tcp-syn",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Other => "other",
            Self::Isis => "isis",
            Self::Ospf => "ospf",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// Whether the kind is a frame for a control process rather than an IP packet
    /// for the kernel.
    #[must_use]
    pub const fn is_frame(self) -> bool {
        matches!(
            self,
            Self::Arp | Self::Nd | Self::PppoeDiscovery | Self::PppControl
        )
    }

    /// Whether the kind goes to the TAP device of the interface it came in on (a
    /// routing protocol the kernel's daemons speak there).
    #[must_use]
    pub const fn is_routing_protocol(self) -> bool {
        matches!(self, Self::Isis | Self::Ospf)
    }
}

/// Where the frames of a punt class go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PuntDestination {
    /// The control process with this socket name, as a whole frame.
    Control(String),
    /// The kernel of the VRF the packet came in on (its TUN).
    Kernel,
    /// The TAP device of the interface the frame came in on, as the whole frame
    /// (`docs/design/overlay.md` section 6).
    Tap,
    /// Nowhere: dropped and counted.
    Drop,
}

/// The longest socket name of a control process.
pub const PUNT_CONTROL_NAME_MAX: usize = 32;

/// Whether `name` can name a control process's socket: 1 to
/// [`PUNT_CONTROL_NAME_MAX`] lower-case letters, digits and `-`, starting with a
/// letter, so that it is one safe path component.
#[must_use]
pub fn is_control_name(name: &str) -> bool {
    name.len() <= PUNT_CONTROL_NAME_MAX
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The most entries a list member of a value has.
const MEMBER_LIST_MAX: u64 = 64;

/// Source NAPT44 (`ietf-nat` type `napt44`): traffic from `inside` leaving through
/// `outside` gets the `external` address (the outside interface's IPv4 address when
/// `None`) and a port from `ports`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nat {
    pub inside: String,
    pub outside: String,
    pub external: Option<std::net::Ipv4Addr>,
    pub ports: NatPorts,
    pub filtering: NatFiltering,
    /// Whether the rate of translated datagrams that may be fragmented is limited
    /// so that their IPv4 IDs do not repeat within the maximum datagram lifetime
    /// (RFC 6864 section 5.2). Left out of the message when it is the default,
    /// `true`.
    pub ipv4_id_rate_limit: bool,
    /// The most public ports one inside host may hold, for each of UDP, TCP and
    /// ICMP (RFC 6888 REQ-4); 0 for no limit. Left out of the message when 0.
    pub ports_per_host: u16,
    /// The most state one inside host may hold: TCP sessions, and the outside
    /// endpoints its UDP and ICMP mappings have sent to (RFC 6888 REQ-5); 0 for
    /// no limit. Left out of the message when 0.
    pub state_per_host: u16,
}

/// Which outside endpoints may reach a mapping (`ietf-nat` `filtering-type`).
/// Left out of the message when it is the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NatFiltering {
    /// Any.
    #[default]
    EndpointIndependent,
    /// Only addresses the mapping has sent to.
    AddressDependent,
    /// Only the address and port the mapping has sent to.
    AddressAndPortDependent,
}

impl NatFiltering {
    /// The `ietf-nat` identity's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EndpointIndependent => "endpoint-independent-filtering",
            Self::AddressDependent => "address-dependent-filtering",
            Self::AddressAndPortDependent => "address-and-port-dependent-filtering",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::EndpointIndependent,
            Self::AddressDependent,
            Self::AddressAndPortDependent,
        ]
        .into_iter()
        .find(|f| f.name() == name)
    }
}

/// The public ports of a NAT (`ietf-nat` `port-set-restrict`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatPorts {
    /// `first..=last`.
    Range { first: u16, last: u16 },
    /// A MAP-E port set (RFC 7597 section 5.1): PSID offset `offset` (`a`), PSID
    /// length `length` (`k`), and the PSID.
    Psid { offset: u8, length: u8, psid: u16 },
}

/// The protocols a firewall rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
    /// ICMPv4 queries; IPv4 rules only.
    Icmp,
    /// ICMPv6 Echo; IPv6 rules only.
    Icmpv6,
}

/// What a firewall rule does: let the flow through and track it (its replies pass
/// too), or drop it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallAction {
    Accept,
    Drop,
}

/// One static mapping of a NAT (`ietf-nat` `mapping-entry` of `type` `static`):
/// `external_port` of the NAT's external address, for `protocol`, always belongs
/// to `internal`:`internal_port`. The entry's `type` and `external-src-address`
/// are left out of the message: only static entries are written, and the external
/// address is the NAT's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatMapping {
    /// [`Protocol::Tcp`] or [`Protocol::Udp`].
    pub protocol: Protocol,
    pub internal: std::net::Ipv4Addr,
    pub internal_port: u16,
    pub external_port: u16,
}

/// One forward rule (`ietf-access-control-list` matches, stateful by `ruster-firewall`).
/// A VRF with any rule drops what no rule accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRule {
    /// `None` for any interface.
    pub ingress: Option<String>,
    pub egress: Option<String>,
    /// IPv4 or IPv6, both of one family.
    pub source: (IpAddr, u8),
    pub destination: (IpAddr, u8),
    pub protocol: Protocol,
    pub source_ports: (u16, u16),
    pub destination_ports: (u16, u16),
    pub action: FirewallAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteAction {
    Forward(Vec<NextHop>),
    /// Next hops given only as gateway addresses, not necessarily on a link (a BGP
    /// NEXT_HOP). Only a route source writes these; ribd resolves them to
    /// [`RouteAction::Forward`] before the FE sees the route.
    Gateways(Vec<IpAddr>),
    /// Addressed to the router.
    Local,
    /// Dropped silently.
    Discard,
    /// Dropped with an ICMP Destination Unreachable.
    Reject,
    /// Looked up again in another VRF.
    LookupVrf(String),
    /// One of the router's SRv6 SIDs (an IPv6 prefix of the default VRF).
    Srv6Local(Srv6Local),
    /// Wrapped by an SR policy; the outer packet is routed in the default VRF.
    Srv6Encap(Srv6Encap),
}

/// What the router does with a packet to one of its SRv6 SIDs (RFC 8986 section 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Srv6Local {
    End {
        flavors: Srv6Flavors,
    },
    /// Out of `interface` to `next_hop`.
    EndX {
        interface: String,
        next_hop: std::net::Ipv6Addr,
        flavors: Srv6Flavors,
    },
    /// The inner IPv4 packet, routed in `vrf`.
    EndDt4 {
        vrf: String,
    },
    /// The inner IPv6 packet, routed in `vrf`.
    EndDt6 {
        vrf: String,
    },
    /// The inner IPv4 or IPv6 packet, routed in `vrf`.
    EndDt46 {
        vrf: String,
    },
    /// The inner IPv6 packet, out of `interface` to `next_hop`.
    EndDx6 {
        interface: String,
        next_hop: std::net::Ipv6Addr,
    },
    /// The inner IPv4 packet, out of `interface` to `next_hop`.
    EndDx4 {
        interface: String,
        next_hop: std::net::Ipv4Addr,
    },
}

/// The flavors of End and End.X (RFC 8986 section 4.16).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Srv6Flavors {
    /// Penultimate Segment Pop.
    pub psp: bool,
    /// Ultimate Segment Pop.
    pub usp: bool,
    /// Ultimate Segment Decapsulation.
    pub usd: bool,
    /// NEXT-CSID (RFC 9800 section 4.1), with the structure of its compressed SIDs.
    pub next_csid: Option<Srv6Csid>,
}

/// The structure of a compressed SID (RFC 9800): the locator block length and the
/// CSID (locator node and function) length, in bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Srv6Csid {
    pub block: u8,
    pub csid: u8,
}

impl Srv6Flavors {
    /// As RFC 8986 section 10.2 and RFC 9800 section 9 name them after the
    /// behaviour: "" for none, " with PSP", " with PSP & USD", " with NEXT-CSID,
    /// PSP, USP & USD".
    fn suffix(self) -> String {
        let names: Vec<&str> = [
            (self.next_csid.is_some(), "NEXT-CSID"),
            (self.psp, "PSP"),
            (self.usp, "USP"),
            (self.usd, "USD"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        match names.as_slice() {
            [] => String::new(),
            [one] => format!(" with {one}"),
            [first @ .., last] => format!(" with {} & {last}", first.join(", ")),
        }
    }

    /// The behaviour's name and flavors of `name` (as [`Srv6Local::name`] writes it).
    fn parse(name: &str) -> Option<(&str, Self)> {
        let Some((base, list)) = name.split_once(" with ") else {
            return Some((name, Self::default()));
        };
        let mut flavors = Self::default();
        let (first, last) = list.rsplit_once(" & ").unwrap_or(("", list));
        let names = first.split(", ").filter(|n| !n.is_empty()).chain([last]);
        for name in names {
            if name == "NEXT-CSID" {
                if flavors.next_csid.is_some() {
                    return None;
                }
                // Its structure comes in members of its own.
                flavors.next_csid = Some(Srv6Csid::default());
                continue;
            }
            let on = match name {
                "PSP" => &mut flavors.psp,
                "USP" => &mut flavors.usp,
                "USD" => &mut flavors.usd,
                _ => return None,
            };
            if *on {
                return None;
            }
            *on = true;
        }
        // Only in the order and form `suffix` writes.
        (flavors.suffix() == format!(" with {list}")).then_some((base, flavors))
    }
}

impl Srv6Local {
    /// The behaviour's name, as RFC 8986 section 10.2 writes it (with its
    /// flavors).
    pub fn name(&self) -> String {
        match self {
            Self::End { flavors } => format!("End{}", flavors.suffix()),
            Self::EndX { flavors, .. } => format!("End.X{}", flavors.suffix()),
            Self::EndDt4 { .. } => "End.DT4".into(),
            Self::EndDt6 { .. } => "End.DT6".into(),
            Self::EndDt46 { .. } => "End.DT46".into(),
            Self::EndDx6 { .. } => "End.DX6".into(),
            Self::EndDx4 { .. } => "End.DX4".into(),
        }
    }
}

/// The segments of an SR policy (H.Encaps, RFC 8986 section 5.1).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Srv6Encap {
    /// The outer source address.
    pub source: std::net::Ipv6Addr,
    /// The first segment first; 1 to [`SRV6_SEGMENTS_MAX`].
    pub segments: Vec<std::net::Ipv6Addr>,
    /// The first segment is left out of the Segment Routing Header (H.Encaps.Red).
    pub reduced: bool,
}

/// The most gateways one route names (as many as the paths ruster-frr takes).
pub const GATEWAYS_MAX: usize = 64;

/// The most segments one SR policy holds.
pub const SRV6_SEGMENTS_MAX: usize = 8;

/// A VLAN sub-interface: frames on `parent` tagged `id` (802.1Q outer tag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vlan {
    pub parent: String,
    /// 1 to 4094.
    pub id: u16,
}

/// An IPv4 in IPv6 tunnel (`ruster-if-tunnel`, a DS-Lite softwire): its packets
/// leave in IPv6 from `local` to `remote`, routed in the default VRF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tunnel {
    pub local: std::net::Ipv6Addr,
    pub remote: std::net::Ipv6Addr,
}

/// A PPPoE session (`ruster-if-pppoe`, RFC 2516) on `parent`, with the session ID
/// and the peer's MAC address the session's daemon found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pppoe {
    pub parent: String,
    /// 1 to 0xfffe (RFC 2516 section 4: 0xffff is reserved, 0 is Discovery's).
    pub session: u16,
    pub peer: [u8; 6],
}

/// The VRF of an interface that names none.
pub const DEFAULT_VRF: &str = "default";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextHop {
    pub interface: String,
    /// `None` for an on-link route, where the destination itself is the next hop.
    pub address: Option<IpAddr>,
}

/// One change to a table: set `value`, or delete the entry when it is `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: Key,
    pub value: Option<Value>,
}

impl Key {
    /// The SID of the table this key belongs to.
    pub fn table(&self) -> u64 {
        match self {
            Self::Interface { .. } => sid::INTERFACE,
            Self::Address { .. } => sid::ADDRESS,
            Self::Route { .. } => sid::ROUTE,
            Self::Neighbor { .. } => sid::NEIGHBOR,
            Self::Nat { .. } => sid::NAT,
            Self::FirewallPolicy { .. } => sid::FIREWALL_POLICY,
            Self::IcmpErrors { .. } => sid::ICMP_ERRORS,
            Self::FirewallRule { .. } => sid::FIREWALL_RULE,
            Self::NatMapping { .. } => sid::NAT_MAPPING,
            Self::Punt { .. } => sid::PUNT,
            Self::SourcePppoe { .. } => sid::SOURCE_PPPOE,
            Self::SourceIpv4 { .. } => sid::SOURCE_IPV4,
            Self::SourcePrefix { .. } => sid::SOURCE_PREFIX,
            Self::SourceIpv6 { .. } => sid::SOURCE_IPV6,
            Self::SourceDns { .. } => sid::SOURCE_DNS,
            Self::Bridge { .. } => sid::BRIDGE,
            Self::BridgePort { .. } => sid::BRIDGE_PORT,
            Self::BridgeMac { .. } => sid::BRIDGE_MAC,
            Self::BridgeLearned { .. } => sid::BRIDGE_LEARNED,
            Self::EtherIp { .. } => sid::ETHERIP,
            Self::Vxlan { .. } => sid::VXLAN,
            Self::Srv6L2 { .. } => sid::SRV6_L2,
            Self::Srv6Evpn { .. } => sid::SRV6_EVPN,
            Self::Srv6SidCounters { .. } => sid::SRV6_SID_COUNTERS,
            Self::Counter { .. } => sid::COUNTER,
            Self::EvpnMac { .. } => sid::EVPN_MAC,
            Self::EvpnFlood { .. } => sid::EVPN_FLOOD,
            Self::EvpnNeighbor { .. } => sid::EVPN_NEIGHBOR,
        }
    }
}

/// Why a change could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelError {
    Cbor(DecodeError),
    /// The instance identifier names a table this model does not have.
    UnknownTable(u64),
    /// A member SID that does not belong to the entry.
    UnknownMember(u64),
    /// A key or member has the wrong shape or an invalid value.
    Invalid(&'static str),
    /// A mandatory member is missing.
    Missing(&'static str),
    /// The value does not match the table of the key.
    WrongTable,
}

impl From<DecodeError> for ModelError {
    fn from(error: DecodeError) -> Self {
        Self::Cbor(error)
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cbor(error) => write!(f, "{error}"),
            Self::UnknownTable(sid) => write!(f, "unknown table SID {sid}"),
            Self::UnknownMember(sid) => write!(f, "unknown member SID {sid}"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Missing(what) => write!(f, "missing {what}"),
            Self::WrongTable => write!(f, "value does not match the table of the key"),
        }
    }
}

impl std::error::Error for ModelError {}

impl Change {
    pub fn set(key: Key, value: Value) -> Self {
        Self {
            key,
            value: Some(value),
        }
    }

    pub fn delete(key: Key) -> Self {
        Self { key, value: None }
    }

    /// Checks what [`Change::decode`] checks, so that everything encoded can be decoded.
    pub fn validate(&self) -> Result<(), ModelError> {
        let name = |text: &str| {
            if text.is_empty() {
                Err(ModelError::Invalid("empty name"))
            } else {
                Ok(())
            }
        };
        match &self.key {
            Key::Interface { name: n } => name(n)?,
            Key::Nat { vrf }
            | Key::FirewallPolicy { vrf }
            | Key::IcmpErrors { vrf }
            | Key::FirewallRule { vrf, .. }
            | Key::NatMapping { vrf, .. } => name(vrf)?,
            Key::Address { interface, .. } | Key::Neighbor { interface, .. } => name(interface)?,
            Key::Punt { class } => name(class)?,
            Key::SourcePppoe { source }
            | Key::SourceIpv4 { source }
            | Key::SourcePrefix { source }
            | Key::SourceIpv6 { source }
            | Key::SourceDns { source } => name(source)?,
            Key::BridgeMac { bridge, mac } => {
                name(bridge)?;
                // A unicast address: a group's frames are flooded.
                if mac[0] & 1 != 0 || *mac == [0; 6] {
                    return Err(ModelError::Invalid("static MAC address"));
                }
            }
            Key::Bridge { name: n } | Key::BridgeLearned { bridge: n, .. } => name(n)?,
            Key::BridgePort { interface }
            | Key::EtherIp { interface }
            | Key::Vxlan { interface }
            | Key::Srv6L2 { interface }
            | Key::Srv6Evpn { interface } => name(interface)?,
            Key::Srv6SidCounters { prefix, len } => {
                if *len > 128 || network(IpAddr::V6(*prefix), *len) != IpAddr::V6(*prefix) {
                    return Err(ModelError::Invalid("SID prefix"));
                }
            }
            Key::Counter { group, name } => {
                if !counter_word(group) || !counter_word(name) {
                    return Err(ModelError::Invalid("counter name"));
                }
            }
            Key::EvpnMac { vni, mac } => {
                // A unicast address: a group's frames are flooded.
                if !(1..=VXLAN_VNI_MAX).contains(vni) || mac[0] & 1 != 0 {
                    return Err(ModelError::Invalid("EVPN VNI and MAC address"));
                }
            }
            Key::EvpnFlood { vni, vtep } => {
                if !(1..=VXLAN_VNI_MAX).contains(vni) || !tunnel_end(*vtep) {
                    return Err(ModelError::Invalid("EVPN VNI and VTEP"));
                }
            }
            Key::EvpnNeighbor { vni, address } => {
                // A host's address: link-local ones too (RFC 9161 covers them).
                let host = !(address.is_unspecified()
                    || address.is_loopback()
                    || address.is_multicast()
                    || matches!(address, IpAddr::V4(v4) if v4.is_broadcast()));
                if !(1..=VXLAN_VNI_MAX).contains(vni) || !host {
                    return Err(ModelError::Invalid("EVPN VNI and address"));
                }
            }
            Key::Route { vrf, prefix, len } => {
                name(vrf)?;
                // The prefix is an address already: what a text of it is checked
                // for is left.
                if *len > max_len(prefix) {
                    return Err(ModelError::Invalid("prefix length"));
                }
                if network(*prefix, *len) != *prefix {
                    return Err(ModelError::Invalid("prefix (host bits set)"));
                }
            }
        }
        match &self.value {
            None => {}
            Some(value) => {
                let table_matches = matches!(
                    (&self.key, value),
                    (Key::Interface { .. }, Value::Interface { .. })
                        | (Key::Address { .. }, Value::Address { .. })
                        | (Key::Route { .. }, Value::Route(_))
                        | (Key::Neighbor { .. }, Value::Neighbor { .. })
                        | (Key::Nat { .. }, Value::Nat(_))
                        | (Key::FirewallPolicy { .. }, Value::FirewallPolicy { .. })
                        | (Key::IcmpErrors { .. }, Value::IcmpErrors { .. })
                        | (Key::FirewallRule { .. }, Value::FirewallRule(_))
                        | (Key::NatMapping { .. }, Value::NatMapping(_))
                        | (Key::Punt { .. }, Value::Punt(_))
                        | (Key::SourcePppoe { .. }, Value::SourcePppoe { .. })
                        | (Key::SourceIpv4 { .. }, Value::SourceIpv4 { .. })
                        | (Key::SourcePrefix { .. }, Value::SourcePrefix { .. })
                        | (Key::SourceIpv6 { .. }, Value::SourceIpv6 { .. })
                        | (Key::SourceDns { .. }, Value::SourceDns { .. })
                        | (Key::Bridge { .. }, Value::Bridge { .. })
                        | (Key::BridgePort { .. }, Value::BridgePort { .. })
                        | (Key::BridgeMac { .. }, Value::BridgeMac { .. })
                        | (Key::BridgeLearned { .. }, Value::BridgeMac { .. })
                        | (Key::EtherIp { .. }, Value::EtherIp { .. })
                        | (Key::Vxlan { .. }, Value::Vxlan { .. })
                        | (Key::Srv6L2 { .. }, Value::Srv6L2 { .. })
                        | (Key::Srv6Evpn { .. }, Value::Srv6Evpn { .. })
                        | (Key::Srv6SidCounters { .. }, Value::Srv6SidCounters { .. })
                        | (Key::Counter { .. }, Value::Counter(_))
                        | (Key::EvpnMac { .. }, Value::EvpnMac { .. })
                        | (Key::EvpnFlood { .. }, Value::EvpnFlood)
                        | (Key::EvpnNeighbor { .. }, Value::EvpnNeighbor { .. })
                );
                if !table_matches {
                    return Err(ModelError::WrongTable);
                }
                match value {
                    Value::Interface { mtu, .. } if !(MIN_MTU..=MAX_MTU).contains(mtu) => {
                        return Err(ModelError::Invalid("mtu"));
                    }
                    Value::Interface {
                        tcp_mss: TcpMss::Limit(0),
                        ..
                    } => {
                        return Err(ModelError::Invalid("tcp-mss"));
                    }
                    Value::EvpnMac { vtep } if !tunnel_end(*vtep) => {
                        return Err(ModelError::Invalid("EVPN VTEP"));
                    }
                    Value::EvpnNeighbor { mac, .. } if mac[0] & 1 != 0 || *mac == [0; 6] => {
                        return Err(ModelError::Invalid("EVPN neighbor MAC address"));
                    }
                    Value::Interface {
                        vlan,
                        tunnel,
                        pppoe,
                        ..
                    } if u8::from(vlan.is_some())
                        + u8::from(tunnel.is_some())
                        + u8::from(pppoe.is_some())
                        > 1 =>
                    {
                        return Err(ModelError::Invalid("more than one of VLAN, tunnel, PPPoE"));
                    }
                    Value::Interface {
                        pppoe: Some(pppoe), ..
                    } if pppoe.session == 0
                        || pppoe.session == 0xffff
                        || pppoe.peer[0] & 1 != 0
                        || pppoe.peer == [0; 6]
                        || name(&pppoe.parent).is_err() =>
                    {
                        return Err(ModelError::Invalid("PPPoE session, peer or parent"));
                    }
                    Value::Interface {
                        tunnel: Some(tunnel),
                        ..
                    } if [tunnel.local, tunnel.remote].iter().any(|a| {
                        a.is_unspecified()
                            || a.is_loopback()
                            || a.is_multicast()
                            || a.is_unicast_link_local()
                    }) =>
                    {
                        return Err(ModelError::Invalid("tunnel address"));
                    }
                    Value::Interface {
                        vrf, vlan, pppoe, ..
                    } => {
                        name(vrf)?;
                        if let (Some(pppoe), Key::Interface { name: own }) = (pppoe, &self.key) {
                            if *own == pppoe.parent {
                                return Err(ModelError::Invalid("PPPoE parent (itself)"));
                            }
                        }
                        if let Some(vlan) = vlan {
                            name(&vlan.parent)?;
                            if !(1..=4094).contains(&vlan.id) {
                                return Err(ModelError::Invalid("VLAN ID"));
                            }
                            if let Key::Interface { name: own } = &self.key {
                                if *own == vlan.parent {
                                    return Err(ModelError::Invalid("VLAN parent (itself)"));
                                }
                            }
                        }
                    }
                    Value::Route(RouteAction::LookupVrf(vrf)) => name(vrf)?,
                    Value::Route(RouteAction::Srv6Local(local)) => {
                        let Key::Route { vrf, prefix, len } = &self.key else {
                            unreachable!("checked above");
                        };
                        if !prefix.is_ipv6() || vrf != DEFAULT_VRF {
                            return Err(ModelError::Invalid("SRv6 SID (IPv6, default VRF)"));
                        }
                        // A SID of no bits would take every IPv6 packet.
                        if *len == 0 {
                            return Err(ModelError::Invalid("SRv6 SID (length 0)"));
                        }
                        // A NEXT-CSID SID is its block and its CSID (RFC 9800 4.1).
                        if let Srv6Local::End { flavors } | Srv6Local::EndX { flavors, .. } = local
                        {
                            if let Some(csid) = flavors.next_csid {
                                if csid.csid == 0
                                    || u16::from(csid.block) + u16::from(csid.csid)
                                        != u16::from(*len)
                                {
                                    return Err(ModelError::Invalid("NEXT-CSID lengths"));
                                }
                            }
                        }
                        let neighbor = match local {
                            Srv6Local::EndX { next_hop, .. }
                            | Srv6Local::EndDx6 { next_hop, .. } => Some(IpAddr::V6(*next_hop)),
                            Srv6Local::EndDx4 { next_hop, .. } => Some(IpAddr::V4(*next_hop)),
                            _ => None,
                        };
                        if neighbor.is_some_and(|a| {
                            a.is_unspecified() || a.is_multicast() || a.is_loopback()
                        }) {
                            return Err(ModelError::Invalid("SRv6 next hop"));
                        }
                        match local {
                            Srv6Local::End { .. } => {}
                            Srv6Local::EndX { interface, .. }
                            | Srv6Local::EndDx6 { interface, .. }
                            | Srv6Local::EndDx4 { interface, .. } => name(interface)?,
                            Srv6Local::EndDt4 { vrf }
                            | Srv6Local::EndDt6 { vrf }
                            | Srv6Local::EndDt46 { vrf } => name(vrf)?,
                        }
                    }
                    Value::Route(RouteAction::Srv6Encap(encap)) => {
                        if encap.segments.is_empty() || encap.segments.len() > SRV6_SEGMENTS_MAX {
                            return Err(ModelError::Invalid("number of SRv6 segments"));
                        }
                        // Global unicast only: a link-local one names no node across
                        // the SR domain.
                        let unusable = |a: &std::net::Ipv6Addr| {
                            a.is_unspecified()
                                || a.is_loopback()
                                || a.is_multicast()
                                || a.is_unicast_link_local()
                        };
                        if unusable(&encap.source) || encap.segments.iter().any(unusable) {
                            return Err(ModelError::Invalid("SRv6 address"));
                        }
                    }
                    Value::Nat(nat) => {
                        name(&nat.inside)?;
                        name(&nat.outside)?;
                        if nat.inside == nat.outside {
                            return Err(ModelError::Invalid("NAT inside equals outside"));
                        }
                        match nat.ports {
                            NatPorts::Range { first, last } if first == 0 || first > last => {
                                return Err(ModelError::Invalid("NAT port range"));
                            }
                            NatPorts::Psid {
                                offset,
                                length,
                                psid,
                            } if offset == 0
                                || length == 0
                                || u16::from(offset) + u16::from(length) >= 16
                                || psid >> length != 0 =>
                            {
                                return Err(ModelError::Invalid("NAT PSID"));
                            }
                            _ => {}
                        }
                    }
                    Value::FirewallRule(rule) => {
                        for interface in [&rule.ingress, &rule.egress].into_iter().flatten() {
                            name(interface)?;
                        }
                        for (address, len) in [rule.source, rule.destination] {
                            parse_prefix(&format!("{address}/{len}"))?;
                        }
                        let ipv6 = rule.source.0.is_ipv6();
                        if rule.destination.0.is_ipv6() != ipv6
                            || (rule.protocol == Protocol::Icmp && ipv6)
                            || (rule.protocol == Protocol::Icmpv6 && !ipv6)
                        {
                            return Err(ModelError::Invalid("firewall rule families"));
                        }
                        for (first, last) in [rule.source_ports, rule.destination_ports] {
                            if first > last {
                                return Err(ModelError::Invalid("firewall port range"));
                            }
                        }
                    }
                    Value::NatMapping(mapping) => {
                        if !matches!(mapping.protocol, Protocol::Tcp | Protocol::Udp) {
                            return Err(ModelError::Invalid("NAT mapping protocol"));
                        }
                        if mapping.internal_port == 0 || mapping.external_port == 0 {
                            return Err(ModelError::Invalid("NAT mapping port"));
                        }
                        let internal = mapping.internal;
                        if internal.is_unspecified()
                            || internal.is_loopback()
                            || internal.is_multicast()
                            || internal.is_broadcast()
                        {
                            return Err(ModelError::Invalid("NAT mapping internal address"));
                        }
                    }
                    Value::Punt(class) => validate_punt(class)?,
                    Value::Bridge {
                        aging_s,
                        max_learned,
                    } => {
                        if !BRIDGE_AGING_RANGE.contains(aging_s) {
                            return Err(ModelError::Invalid("aging-time"));
                        }
                        if *max_learned == 0 {
                            return Err(ModelError::Invalid("max-learned"));
                        }
                    }
                    Value::BridgePort { bridge } => {
                        name(bridge)?;
                        if let Key::BridgePort { interface } = &self.key {
                            if interface == bridge {
                                return Err(ModelError::Invalid("bridge port (the bridge itself)"));
                            }
                        }
                    }
                    Value::BridgeMac { interface, vtep } => {
                        name(interface)?;
                        if vtep.is_some_and(|v| v.is_unspecified() || v.is_multicast()) {
                            return Err(ModelError::Invalid("static MAC address's VTEP"));
                        }
                        if let Key::BridgeMac { bridge, .. } = &self.key {
                            if interface == bridge {
                                return Err(ModelError::Invalid(
                                    "static MAC address (on the bridge itself)",
                                ));
                            }
                        }
                    }
                    Value::EtherIp { local, remote } => {
                        let unicast = |a: &IpAddr| tunnel_end(*a);
                        if local.is_ipv4() != remote.is_ipv4()
                            || !unicast(local)
                            || !unicast(remote)
                            || local == remote
                        {
                            return Err(ModelError::Invalid("EtherIP local and remote"));
                        }
                    }
                    Value::Srv6Evpn {
                        source,
                        vni,
                        unicast,
                        multicast,
                    } => {
                        let unicast_address = |a: &std::net::Ipv6Addr| {
                            !(a.is_unspecified() || a.is_loopback() || a.is_multicast())
                        };
                        if !(1..=VXLAN_VNI_MAX).contains(vni)
                            || ![source, unicast, multicast]
                                .into_iter()
                                .all(unicast_address)
                            || unicast == multicast
                        {
                            return Err(ModelError::Invalid("SRv6 EVPN VNI and addresses"));
                        }
                    }
                    Value::Srv6L2 {
                        source,
                        sid,
                        segments,
                        ..
                    } => {
                        let unicast = |a: &std::net::Ipv6Addr| {
                            !(a.is_unspecified() || a.is_loopback() || a.is_multicast())
                        };
                        if !unicast(source)
                            || !unicast(sid)
                            || segments.is_empty()
                            || segments.len() > SRV6_SEGMENTS_MAX
                            || !segments.iter().all(unicast)
                        {
                            return Err(ModelError::Invalid("SRv6 L2 addresses"));
                        }
                    }
                    Value::Vxlan {
                        vni,
                        local,
                        remotes,
                        port,
                        underlay_vrf,
                    } => {
                        name(underlay_vrf)?;
                        if *port == 0 {
                            return Err(ModelError::Invalid("port"));
                        }
                        if !(1..=VXLAN_VNI_MAX).contains(vni) {
                            return Err(ModelError::Invalid("VNI"));
                        }
                        let unicast = |a: &IpAddr| tunnel_end(*a);
                        let bad = |(at, a): (usize, &IpAddr)| {
                            a.is_ipv4() != local.is_ipv4()
                                || !unicast(a)
                                || a == local
                                || remotes[..at].contains(a)
                        };
                        if !unicast(local)
                            || remotes.len() as u64 > MEMBER_LIST_MAX
                            || remotes.iter().enumerate().any(bad)
                        {
                            return Err(ModelError::Invalid("VXLAN local and remote VTEPs"));
                        }
                    }
                    Value::SourcePppoe {
                        session,
                        peer,
                        mtu,
                        lifetime,
                    } => {
                        if *session == 0 || *session == 0xffff {
                            return Err(ModelError::Invalid("PPPoE session"));
                        }
                        if peer[0] & 1 != 0 || *peer == [0; 6] {
                            return Err(ModelError::Invalid("PPPoE peer"));
                        }
                        if *mtu < MIN_MTU {
                            return Err(ModelError::Invalid("mtu"));
                        }
                        if *lifetime == 0 {
                            return Err(ModelError::Invalid("lifetime"));
                        }
                    }
                    Value::SourceIpv4 {
                        prefix_len,
                        lifetime,
                        ..
                    } => {
                        if *prefix_len == 0 || *prefix_len > 32 {
                            return Err(ModelError::Invalid("prefix length"));
                        }
                        if *lifetime == 0 {
                            return Err(ModelError::Invalid("lifetime"));
                        }
                    }
                    Value::SourcePrefix {
                        prefix,
                        prefix_len,
                        preferred,
                        valid,
                        lifetime,
                    } => {
                        let address = IpAddr::V6(*prefix);
                        if *prefix_len == 0
                            || *prefix_len > 128
                            || network(address, *prefix_len) != address
                        {
                            return Err(ModelError::Invalid("prefix"));
                        }
                        if preferred > valid || *valid == 0 {
                            return Err(ModelError::Invalid("prefix lifetimes"));
                        }
                        if *lifetime == 0 {
                            return Err(ModelError::Invalid("lifetime"));
                        }
                    }
                    Value::SourceIpv6 {
                        prefix_len,
                        lifetime,
                        ..
                    } => {
                        if *prefix_len == 0 || *prefix_len > 128 {
                            return Err(ModelError::Invalid("prefix length"));
                        }
                        if *lifetime == 0 {
                            return Err(ModelError::Invalid("lifetime"));
                        }
                    }
                    Value::SourceDns { servers, lifetime } => {
                        if servers.is_empty() || servers.len() > SOURCE_DNS_MAX {
                            return Err(ModelError::Invalid("number of DNS servers"));
                        }
                        if *lifetime == 0 {
                            return Err(ModelError::Invalid("lifetime"));
                        }
                    }
                    Value::Address { prefix_len } => {
                        let Key::Address { address, .. } = &self.key else {
                            unreachable!("checked above");
                        };
                        if *prefix_len > max_len(address) {
                            return Err(ModelError::Invalid("prefix length"));
                        }
                    }
                    Value::Route(RouteAction::Forward(hops)) => {
                        if hops.is_empty() {
                            return Err(ModelError::Missing("next-hop"));
                        }
                        let Key::Route { prefix, .. } = &self.key else {
                            unreachable!("checked above");
                        };
                        for hop in hops {
                            name(&hop.interface)?;
                            if hop.address.is_some_and(|a| a.is_ipv4() != prefix.is_ipv4()) {
                                return Err(ModelError::Invalid("next hop address family"));
                            }
                        }
                    }
                    Value::Route(RouteAction::Gateways(gateways)) => {
                        if gateways.is_empty() {
                            return Err(ModelError::Missing("next-hop"));
                        }
                        let Key::Route { prefix, .. } = &self.key else {
                            unreachable!("checked above");
                        };
                        if gateways.iter().any(|a| a.is_ipv4() != prefix.is_ipv4()) {
                            return Err(ModelError::Invalid("next hop address family"));
                        }
                        if gateways.len() > GATEWAYS_MAX {
                            return Err(ModelError::Invalid("number of gateways"));
                        }
                        if gateways
                            .iter()
                            .any(|a| a.is_unspecified() || a.is_multicast() || a.is_loopback())
                        {
                            return Err(ModelError::Invalid("gateway address"));
                        }
                        // A link-local address says nothing of its link.
                        if gateways
                            .iter()
                            .any(|a| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local()))
                        {
                            return Err(ModelError::Invalid("link-local gateway"));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Writes the change after [`Change::validate`]; nothing is written on error.
    pub fn encode(&self, e: &mut Encoder<'_>) -> Result<(), ModelError> {
        self.validate()?;
        e.map(1);
        encode_key(&self.key, e);
        match &self.value {
            None => {
                e.null();
            }
            Some(value) => encode_value(value, e),
        }
        Ok(())
    }

    pub fn decode(d: &mut Decoder<'_>) -> Result<Self, ModelError> {
        if d.map()? != 1 {
            return Err(ModelError::Invalid("change (expected one pair)"));
        }
        let key = decode_key(d)?;
        let value = if d.peek_kind()? == Kind::Null {
            d.null()?;
            None
        } else {
            Some(decode_value(key.table(), d)?)
        };
        let change = Self { key, value };
        change.validate()?;
        Ok(change)
    }
}

/// Encodes a key as an instance identifier: `[table SID, key...]`.
pub fn encode_key(key: &Key, e: &mut Encoder<'_>) {
    match key {
        Key::Interface { name } => {
            e.array(2).u64(sid::INTERFACE).text(name);
        }
        Key::Address { interface, address } => {
            e.array(3)
                .u64(sid::ADDRESS)
                .text(interface)
                .text(IpText::of(*address).as_str());
        }
        Key::Route { vrf, prefix, len } => {
            e.array(3)
                .u64(sid::ROUTE)
                .text(vrf)
                .text(IpText::prefix(*prefix, *len).as_str());
        }
        Key::Neighbor { interface, address } => {
            e.array(3)
                .u64(sid::NEIGHBOR)
                .text(interface)
                .text(IpText::of(*address).as_str());
        }
        Key::Nat { vrf } => {
            e.array(2).u64(sid::NAT).text(vrf);
        }
        Key::FirewallPolicy { vrf } => {
            e.array(2).u64(sid::FIREWALL_POLICY).text(vrf);
        }
        Key::IcmpErrors { vrf } => {
            e.array(2).u64(sid::ICMP_ERRORS).text(vrf);
        }
        Key::Punt { class } => {
            e.array(2).u64(sid::PUNT).text(class);
        }
        Key::SourcePppoe { source } => {
            e.array(2).u64(sid::SOURCE_PPPOE).text(source);
        }
        Key::SourceIpv4 { source } => {
            e.array(2).u64(sid::SOURCE_IPV4).text(source);
        }
        Key::SourcePrefix { source } => {
            e.array(2).u64(sid::SOURCE_PREFIX).text(source);
        }
        Key::SourceIpv6 { source } => {
            e.array(2).u64(sid::SOURCE_IPV6).text(source);
        }
        Key::SourceDns { source } => {
            e.array(2).u64(sid::SOURCE_DNS).text(source);
        }
        Key::Bridge { name } => {
            e.array(2).u64(sid::BRIDGE).text(name);
        }
        Key::BridgePort { interface } => {
            e.array(2).u64(sid::BRIDGE_PORT).text(interface);
        }
        Key::EtherIp { interface } => {
            e.array(2).u64(sid::ETHERIP).text(interface);
        }
        Key::Srv6L2 { interface } => {
            e.array(2).u64(sid::SRV6_L2).text(interface);
        }
        Key::Srv6Evpn { interface } => {
            e.array(2).u64(sid::SRV6_EVPN).text(interface);
        }
        Key::Srv6SidCounters { prefix, len } => {
            e.array(2)
                .u64(sid::SRV6_SID_COUNTERS)
                .text(&format!("{prefix}/{len}"));
        }
        Key::Counter { group, name } => {
            e.array(3).u64(sid::COUNTER).text(group).text(name);
        }
        Key::EvpnMac { vni, mac } => {
            e.array(3)
                .u64(sid::EVPN_MAC)
                .text(&vni.to_string())
                .text(&format_mac(mac));
        }
        Key::EvpnFlood { vni, vtep } => {
            e.array(3)
                .u64(sid::EVPN_FLOOD)
                .text(&vni.to_string())
                .text(&vtep.to_string());
        }
        Key::EvpnNeighbor { vni, address } => {
            e.array(3)
                .u64(sid::EVPN_NEIGHBOR)
                .text(&vni.to_string())
                .text(&address.to_string());
        }
        Key::Vxlan { interface } => {
            e.array(2).u64(sid::VXLAN).text(interface);
        }
        Key::BridgeMac { bridge, mac } => {
            e.array(3)
                .u64(sid::BRIDGE_MAC)
                .text(bridge)
                .text(&format_mac(mac));
        }
        Key::BridgeLearned { bridge, mac } => {
            e.array(3)
                .u64(sid::BRIDGE_LEARNED)
                .text(bridge)
                .text(&format_mac(mac));
        }
        Key::FirewallRule { vrf, id } => {
            e.array(3)
                .u64(sid::FIREWALL_RULE)
                .text(vrf)
                .u64(u64::from(*id));
        }
        Key::NatMapping { vrf, index } => {
            e.array(3)
                .u64(sid::NAT_MAPPING)
                .text(vrf)
                .u64(u64::from(*index));
        }
    }
}

pub fn decode_key(d: &mut Decoder<'_>) -> Result<Key, ModelError> {
    let len = d.array()?;
    let table = d.u64()?;
    let expected = match table {
        sid::INTERFACE
        | sid::NAT
        | sid::FIREWALL_POLICY
        | sid::ICMP_ERRORS
        | sid::PUNT
        | sid::SOURCE_PPPOE
        | sid::SOURCE_IPV4
        | sid::SOURCE_PREFIX
        | sid::SOURCE_IPV6
        | sid::SOURCE_DNS
        | sid::BRIDGE
        | sid::BRIDGE_PORT
        | sid::ETHERIP
        | sid::VXLAN
        | sid::SRV6_L2
        | sid::SRV6_EVPN
        | sid::SRV6_SID_COUNTERS => 2,
        sid::ADDRESS
        | sid::ROUTE
        | sid::NEIGHBOR
        | sid::FIREWALL_RULE
        | sid::NAT_MAPPING
        | sid::BRIDGE_MAC
        | sid::BRIDGE_LEARNED
        | sid::COUNTER
        | sid::EVPN_MAC
        | sid::EVPN_FLOOD
        | sid::EVPN_NEIGHBOR => 3,
        other => return Err(ModelError::UnknownTable(other)),
    };
    if len != expected {
        return Err(ModelError::Invalid("instance identifier length"));
    }
    let first = d.text()?.to_owned();
    if first.is_empty() {
        return Err(ModelError::Invalid("empty name"));
    }
    Ok(match table {
        sid::INTERFACE => Key::Interface { name: first },
        sid::NAT => Key::Nat { vrf: first },
        sid::FIREWALL_POLICY => Key::FirewallPolicy { vrf: first },
        sid::ICMP_ERRORS => Key::IcmpErrors { vrf: first },
        sid::PUNT => Key::Punt { class: first },
        sid::SOURCE_PPPOE => Key::SourcePppoe { source: first },
        sid::SOURCE_IPV4 => Key::SourceIpv4 { source: first },
        sid::SOURCE_PREFIX => Key::SourcePrefix { source: first },
        sid::SOURCE_IPV6 => Key::SourceIpv6 { source: first },
        sid::SOURCE_DNS => Key::SourceDns { source: first },
        sid::BRIDGE => Key::Bridge { name: first },
        sid::BRIDGE_PORT => Key::BridgePort { interface: first },
        sid::ETHERIP => Key::EtherIp { interface: first },
        sid::VXLAN => Key::Vxlan { interface: first },
        sid::SRV6_L2 => Key::Srv6L2 { interface: first },
        sid::SRV6_EVPN => Key::Srv6Evpn { interface: first },
        sid::SRV6_SID_COUNTERS => {
            let (prefix, len) = first
                .split_once('/')
                .and_then(|(p, l)| Some((parse_ipv6(p).ok()?, l.parse::<u8>().ok()?)))
                .filter(|(_, len)| *len <= 128)
                .ok_or(ModelError::Invalid("SID prefix"))?;
            Key::Srv6SidCounters { prefix, len }
        }
        sid::BRIDGE_MAC => Key::BridgeMac {
            bridge: first,
            mac: parse_mac(d.text()?)?,
        },
        sid::COUNTER => {
            let name = d.text()?.to_owned();
            if !counter_word(&first) || !counter_word(&name) {
                return Err(ModelError::Invalid("counter name"));
            }
            Key::Counter { group: first, name }
        }
        sid::EVPN_MAC | sid::EVPN_FLOOD | sid::EVPN_NEIGHBOR => {
            let vni = first
                .parse::<u32>()
                .map_err(|_| ModelError::Invalid("VNI"))?;
            let second = d.text()?;
            if table == sid::EVPN_MAC {
                Key::EvpnMac {
                    vni,
                    mac: parse_mac(second)?,
                }
            } else if table == sid::EVPN_FLOOD {
                Key::EvpnFlood {
                    vni,
                    vtep: parse_ip(second)?,
                }
            } else {
                Key::EvpnNeighbor {
                    vni,
                    address: parse_ip(second)?,
                }
            }
        }
        sid::BRIDGE_LEARNED => Key::BridgeLearned {
            bridge: first,
            mac: parse_mac(d.text()?)?,
        },
        sid::FIREWALL_RULE => Key::FirewallRule {
            vrf: first,
            id: u32::try_from(d.u64()?).map_err(|_| ModelError::Invalid("rule id"))?,
        },
        sid::NAT_MAPPING => Key::NatMapping {
            vrf: first,
            index: u32::try_from(d.u64()?).map_err(|_| ModelError::Invalid("mapping index"))?,
        },
        sid::ADDRESS => Key::Address {
            interface: first,
            address: parse_ip(d.text()?)?,
        },
        sid::ROUTE => {
            let (prefix, len) = parse_prefix(d.text()?)?;
            Key::Route {
                vrf: first,
                prefix,
                len,
            }
        }
        _ => Key::Neighbor {
            interface: first,
            address: parse_ip(d.text()?)?,
        },
    })
}

fn encode_value(value: &Value, e: &mut Encoder<'_>) {
    match value {
        Value::Interface {
            enabled,
            mac,
            mtu,
            vrf,
            vlan,
            tunnel,
            pppoe,
            tcp_mss,
        } => {
            let named = vrf != DEFAULT_VRF;
            let members = 3
                + u64::from(*tcp_mss != TcpMss::Off)
                + u64::from(named)
                + if vlan.is_some() { 2 } else { 0 }
                + if tunnel.is_some() { 2 } else { 0 }
                + if pppoe.is_some() { 3 } else { 0 };
            e.map(members)
                .u64(sid::INTERFACE_ENABLED - sid::INTERFACE)
                .bool(*enabled)
                .u64(sid::INTERFACE_PHYS_ADDRESS - sid::INTERFACE)
                .text(&format_mac(mac))
                .u64(sid::INTERFACE_MTU - sid::INTERFACE)
                .u64(u64::from(*mtu));
            if named {
                e.u64(sid::INTERFACE_BIND_NI_NAME - sid::INTERFACE)
                    .text(vrf);
            }
            if let Some(vlan) = vlan {
                e.u64(sid::INTERFACE_PARENT - sid::INTERFACE)
                    .text(&vlan.parent)
                    .u64(sid::INTERFACE_VLAN_ID - sid::INTERFACE)
                    .u64(u64::from(vlan.id));
            }
            if let Some(tunnel) = tunnel {
                e.u64(sid::INTERFACE_TUNNEL_LOCAL - sid::INTERFACE)
                    .text(&tunnel.local.to_string())
                    .u64(sid::INTERFACE_TUNNEL_REMOTE - sid::INTERFACE)
                    .text(&tunnel.remote.to_string());
            }
            if let Some(pppoe) = pppoe {
                e.u64(sid::INTERFACE_PPPOE_PARENT - sid::INTERFACE)
                    .text(&pppoe.parent)
                    .u64(sid::INTERFACE_PPPOE_SESSION - sid::INTERFACE)
                    .u64(u64::from(pppoe.session))
                    .u64(sid::INTERFACE_PPPOE_PEER - sid::INTERFACE)
                    .text(&format_mac(&pppoe.peer));
            }
            match tcp_mss {
                TcpMss::Off => {}
                TcpMss::Auto => {
                    e.u64(sid::INTERFACE_TCP_MSS_AUTO - sid::INTERFACE)
                        .bool(true);
                }
                TcpMss::Limit(limit) => {
                    e.u64(sid::INTERFACE_TCP_MSS_LIMIT - sid::INTERFACE)
                        .u64(u64::from(*limit));
                }
            }
        }
        Value::Address { prefix_len } => {
            e.map(1)
                .u64(sid::ADDRESS_PREFIX_LENGTH - sid::ADDRESS)
                .u64(u64::from(*prefix_len));
        }
        Value::Route(action) => {
            e.map(match action {
                RouteAction::Srv6Local(Srv6Local::End { flavors }) => {
                    1 + 2 * u64::from(flavors.next_csid.is_some())
                }
                RouteAction::Srv6Local(Srv6Local::EndX { flavors, .. }) => {
                    3 + 2 * u64::from(flavors.next_csid.is_some())
                }
                RouteAction::Srv6Local(Srv6Local::EndDx6 { .. } | Srv6Local::EndDx4 { .. }) => 3,
                RouteAction::Srv6Local(_) => 2,
                RouteAction::Srv6Encap(_) => 3,
                _ => 1,
            });
            match action {
                RouteAction::Forward(hops) => {
                    e.u64(sid::ROUTE_NEXT_HOP - sid::ROUTE)
                        .array(hops.len() as u64);
                    for hop in hops {
                        let delta = |member: u64| member - sid::ROUTE_NEXT_HOP;
                        e.map(if hop.address.is_some() { 2 } else { 1 })
                            .u64(delta(sid::NEXT_HOP_INTERFACE))
                            .text(&hop.interface);
                        if let Some(address) = hop.address {
                            e.u64(delta(sid::NEXT_HOP_ADDRESS))
                                .text(IpText::of(address).as_str());
                        }
                    }
                }
                RouteAction::Gateways(gateways) => {
                    e.u64(sid::ROUTE_NEXT_HOP - sid::ROUTE)
                        .array(gateways.len() as u64);
                    for gateway in gateways {
                        e.map(1)
                            .u64(sid::NEXT_HOP_ADDRESS - sid::ROUTE_NEXT_HOP)
                            .text(IpText::of(*gateway).as_str());
                    }
                }
                RouteAction::Local => {
                    e.u64(sid::ROUTE_LOCAL - sid::ROUTE).bool(true);
                }
                RouteAction::Discard => {
                    e.u64(sid::ROUTE_DISCARD - sid::ROUTE).bool(true);
                }
                RouteAction::Reject => {
                    e.u64(sid::ROUTE_REJECT - sid::ROUTE).bool(true);
                }
                RouteAction::LookupVrf(vrf) => {
                    e.u64(sid::ROUTE_LOOKUP_VRF - sid::ROUTE).text(vrf);
                }
                RouteAction::Srv6Local(local) => encode_srv6_local(e, local),
                RouteAction::Srv6Encap(encap) => encode_srv6_encap(e, encap),
            }
        }
        Value::Neighbor { mac } => {
            e.map(1)
                .u64(sid::NEIGHBOR_LINK_LAYER_ADDRESS - sid::NEIGHBOR)
                .text(&format_mac(mac));
        }
        Value::SourcePppoe {
            session,
            peer,
            mtu,
            lifetime,
        } => {
            let d = |member: u64| member - sid::SOURCE_PPPOE;
            e.map(4)
                .u64(d(sid::SOURCE_PPPOE_SESSION))
                .u64(u64::from(*session))
                .u64(d(sid::SOURCE_PPPOE_PEER))
                .text(&format_mac(peer))
                .u64(d(sid::SOURCE_PPPOE_MTU))
                .u64(u64::from(*mtu))
                .u64(d(sid::SOURCE_PPPOE_LIFETIME))
                .u64(u64::from(*lifetime));
        }
        Value::SourceIpv4 {
            address,
            prefix_len,
            lifetime,
        } => {
            let d = |member: u64| member - sid::SOURCE_IPV4;
            e.map(3)
                .u64(d(sid::SOURCE_IPV4_ADDRESS))
                .text(IpText::of(*address).as_str())
                .u64(d(sid::SOURCE_IPV4_PREFIX_LENGTH))
                .u64(u64::from(*prefix_len))
                .u64(d(sid::SOURCE_IPV4_LIFETIME))
                .u64(u64::from(*lifetime));
        }
        Value::SourcePrefix {
            prefix,
            prefix_len,
            preferred,
            valid,
            lifetime,
        } => {
            let d = |member: u64| member - sid::SOURCE_PREFIX;
            e.map(5)
                .u64(d(sid::SOURCE_PREFIX_PREFIX))
                .text(IpText::of(*prefix).as_str())
                .u64(d(sid::SOURCE_PREFIX_PREFIX_LENGTH))
                .u64(u64::from(*prefix_len))
                .u64(d(sid::SOURCE_PREFIX_PREFERRED))
                .u64(u64::from(*preferred))
                .u64(d(sid::SOURCE_PREFIX_VALID))
                .u64(u64::from(*valid))
                .u64(d(sid::SOURCE_PREFIX_LIFETIME))
                .u64(u64::from(*lifetime));
        }
        Value::SourceIpv6 {
            address,
            prefix_len,
            lifetime,
        } => {
            let d = |member: u64| member - sid::SOURCE_IPV6;
            e.map(3)
                .u64(d(sid::SOURCE_IPV6_ADDRESS))
                .text(IpText::of(*address).as_str())
                .u64(d(sid::SOURCE_IPV6_PREFIX_LENGTH))
                .u64(u64::from(*prefix_len))
                .u64(d(sid::SOURCE_IPV6_LIFETIME))
                .u64(u64::from(*lifetime));
        }
        Value::SourceDns { servers, lifetime } => {
            let d = |member: u64| member - sid::SOURCE_DNS;
            e.map(2)
                .u64(d(sid::SOURCE_DNS_ADDRESS))
                .array(servers.len() as u64);
            for server in servers {
                e.text(&server.to_string());
            }
            e.u64(d(sid::SOURCE_DNS_LIFETIME)).u64(u64::from(*lifetime));
        }
        Value::IcmpErrors {
            ipv4_interval_ms,
            ipv6_burst,
            ipv6_interval_ms,
        } => {
            let d = |member: u64| member - sid::ICMP_ERRORS;
            e.map(3)
                .u64(d(sid::ICMP_ERRORS_IPV4_INTERVAL))
                .u64(u64::from(*ipv4_interval_ms))
                .u64(d(sid::ICMP_ERRORS_IPV6_BURST))
                .u64(u64::from(*ipv6_burst))
                .u64(d(sid::ICMP_ERRORS_IPV6_INTERVAL))
                .u64(u64::from(*ipv6_interval_ms));
        }
        Value::FirewallPolicy { filtering, outside } => {
            let default = *filtering == NatFiltering::default();
            e.map(u64::from(!default) + u64::from(!outside.is_empty()));
            if !default {
                e.u64(sid::FIREWALL_POLICY_FILTERING - sid::FIREWALL_POLICY)
                    .text(filtering.name());
            }
            if !outside.is_empty() {
                e.u64(sid::FIREWALL_POLICY_OUTSIDE - sid::FIREWALL_POLICY)
                    .array(outside.len() as u64);
                for name in outside {
                    e.text(name);
                }
            }
        }
        Value::Nat(nat) => {
            let d = |member: u64| member - sid::NAT;
            let ports = match nat.ports {
                NatPorts::Range { .. } => 2,
                NatPorts::Psid { .. } => 3,
            };
            let filtering = nat.filtering != NatFiltering::default();
            let no_id_limit = !nat.ipv4_id_rate_limit;
            e.map(
                2 + ports
                    + u64::from(nat.external.is_some())
                    + u64::from(filtering)
                    + u64::from(no_id_limit)
                    + u64::from(nat.ports_per_host != 0)
                    + u64::from(nat.state_per_host != 0),
            );
            if filtering {
                e.u64(d(sid::NAT_FILTERING)).text(nat.filtering.name());
            }
            if no_id_limit {
                e.u64(d(sid::NAT_IPV4_ID_RATE_LIMIT)).bool(false);
            }
            if nat.ports_per_host != 0 {
                e.u64(d(sid::NAT_PORTS_PER_HOST))
                    .u64(u64::from(nat.ports_per_host));
            }
            if nat.state_per_host != 0 {
                e.u64(d(sid::NAT_STATE_PER_HOST))
                    .u64(u64::from(nat.state_per_host));
            }
            e.u64(d(sid::NAT_INSIDE))
                .text(&nat.inside)
                .u64(d(sid::NAT_OUTSIDE))
                .text(&nat.outside);
            match nat.ports {
                NatPorts::Range { first, last } => {
                    e.u64(d(sid::NAT_FIRST_PORT))
                        .u64(u64::from(first))
                        .u64(d(sid::NAT_LAST_PORT))
                        .u64(u64::from(last));
                }
                NatPorts::Psid {
                    offset,
                    length,
                    psid,
                } => {
                    e.u64(d(sid::NAT_PSID_OFFSET))
                        .u64(u64::from(offset))
                        .u64(d(sid::NAT_PSID_LENGTH))
                        .u64(u64::from(length))
                        .u64(d(sid::NAT_PSID))
                        .u64(u64::from(psid));
                }
            }
            if let Some(external) = nat.external {
                e.u64(d(sid::NAT_EXTERNAL)).text(&external.to_string());
            }
        }
        Value::Punt(class) => encode_punt(class, e),
        Value::Bridge {
            aging_s,
            max_learned,
        } => {
            e.map(2)
                .u64(sid::BRIDGE_AGING_TIME - sid::BRIDGE)
                .u64(u64::from(*aging_s))
                .u64(sid::BRIDGE_MAX_LEARNED - sid::BRIDGE)
                .u64(u64::from(*max_learned));
        }
        Value::BridgePort { bridge } => {
            e.map(1)
                .u64(sid::BRIDGE_PORT_BRIDGE - sid::BRIDGE_PORT)
                .text(bridge);
        }
        Value::BridgeMac { interface, vtep } => {
            e.map(1 + u64::from(vtep.is_some()))
                .u64(sid::BRIDGE_MAC_PORT - sid::BRIDGE_MAC)
                .text(interface);
            if let Some(vtep) = vtep {
                e.u64(sid::BRIDGE_MAC_VTEP - sid::BRIDGE_MAC)
                    .text(&vtep.to_string());
            }
        }
        Value::Vxlan {
            vni,
            local,
            remotes,
            port,
            underlay_vrf,
        } => {
            let other_vrf = underlay_vrf != DEFAULT_VRF;
            e.map(4 + u64::from(other_vrf))
                .u64(sid::VXLAN_VNI - sid::VXLAN)
                .u64(u64::from(*vni))
                .u64(sid::VXLAN_LOCAL - sid::VXLAN)
                .text(&local.to_string())
                .u64(sid::VXLAN_REMOTE - sid::VXLAN)
                .array(remotes.len() as u64);
            for remote in remotes {
                e.text(&remote.to_string());
            }
            e.u64(sid::VXLAN_PORT - sid::VXLAN).u64(u64::from(*port));
            if other_vrf {
                e.u64(sid::VXLAN_VRF - sid::VXLAN).text(underlay_vrf);
            }
        }
        Value::Srv6Evpn {
            source,
            vni,
            unicast,
            multicast,
        } => {
            let d = |member: u64| member - sid::SRV6_EVPN;
            e.map(4)
                .u64(d(sid::SRV6_EVPN_SOURCE))
                .text(&source.to_string())
                .u64(d(sid::SRV6_EVPN_VNI))
                .u64(u64::from(*vni))
                .u64(d(sid::SRV6_EVPN_UNICAST))
                .text(&unicast.to_string())
                .u64(d(sid::SRV6_EVPN_MULTICAST))
                .text(&multicast.to_string());
        }
        Value::Srv6L2 {
            source,
            sid: address,
            segments,
            reduced,
        } => {
            let d = |member: u64| member - sid::SRV6_L2;
            e.map(4)
                .u64(d(sid::SRV6_L2_SOURCE))
                .text(&source.to_string())
                .u64(d(sid::SRV6_L2_SID))
                .text(&address.to_string())
                .u64(d(sid::SRV6_L2_SEGMENTS))
                .array(segments.len() as u64);
            for segment in segments {
                e.text(&segment.to_string());
            }
            e.u64(d(sid::SRV6_L2_REDUCED)).bool(*reduced);
        }
        Value::EvpnMac { vtep } => {
            e.map(1)
                .u64(sid::EVPN_MAC_VTEP - sid::EVPN_MAC)
                .text(&vtep.to_string());
        }
        Value::EvpnFlood => {
            e.map(0);
        }
        Value::EvpnNeighbor { mac, router } => {
            e.map(2)
                .u64(sid::EVPN_NEIGHBOR_MAC - sid::EVPN_NEIGHBOR)
                .text(&format_mac(mac))
                .u64(sid::EVPN_NEIGHBOR_ROUTER - sid::EVPN_NEIGHBOR)
                .bool(*router);
        }
        Value::Counter(value) => {
            e.map(1).u64(sid::COUNTER_VALUE - sid::COUNTER).u64(*value);
        }
        Value::Srv6SidCounters { packets, bytes } => {
            e.map(2)
                .u64(sid::SRV6_SID_PACKETS - sid::SRV6_SID_COUNTERS)
                .u64(*packets)
                .u64(sid::SRV6_SID_BYTES - sid::SRV6_SID_COUNTERS)
                .u64(*bytes);
        }
        Value::EtherIp { local, remote } => {
            e.map(2)
                .u64(sid::ETHERIP_LOCAL - sid::ETHERIP)
                .text(&local.to_string())
                .u64(sid::ETHERIP_REMOTE - sid::ETHERIP)
                .text(&remote.to_string());
        }
        Value::NatMapping(mapping) => {
            let d = |member: u64| member - sid::NAT_MAPPING;
            e.map(4)
                .u64(d(sid::NAT_MAPPING_PROTOCOL))
                // `transport-protocol` is the IP protocol number.
                .u64(if mapping.protocol == Protocol::Tcp {
                    6
                } else {
                    17
                })
                .u64(d(sid::NAT_MAPPING_INTERNAL_ADDRESS))
                // `internal-src-address` is a prefix.
                .text(&format!("{}/32", mapping.internal))
                .u64(d(sid::NAT_MAPPING_INTERNAL_PORT))
                .u64(u64::from(mapping.internal_port))
                .u64(d(sid::NAT_MAPPING_EXTERNAL_PORT))
                .u64(u64::from(mapping.external_port));
        }
        Value::FirewallRule(rule) => {
            let d = |member: u64| member - sid::FIREWALL_RULE;
            let members = 8 + u64::from(rule.ingress.is_some()) + u64::from(rule.egress.is_some());
            e.map(members)
                .u64(d(sid::FIREWALL_SOURCE))
                .text(&format!("{}/{}", rule.source.0, rule.source.1))
                .u64(d(sid::FIREWALL_DESTINATION))
                .text(&format!("{}/{}", rule.destination.0, rule.destination.1))
                .u64(d(sid::FIREWALL_PROTOCOL))
                .text(match rule.protocol {
                    Protocol::Tcp => "tcp",
                    Protocol::Udp => "udp",
                    Protocol::Icmp => "icmp",
                    Protocol::Icmpv6 => "icmpv6",
                })
                .u64(d(sid::FIREWALL_SOURCE_PORT_LOW))
                .u64(u64::from(rule.source_ports.0))
                .u64(d(sid::FIREWALL_SOURCE_PORT_HIGH))
                .u64(u64::from(rule.source_ports.1))
                .u64(d(sid::FIREWALL_DESTINATION_PORT_LOW))
                .u64(u64::from(rule.destination_ports.0))
                .u64(d(sid::FIREWALL_DESTINATION_PORT_HIGH))
                .u64(u64::from(rule.destination_ports.1))
                .u64(d(sid::FIREWALL_ACTION))
                .text(match rule.action {
                    FirewallAction::Accept => "accept",
                    FirewallAction::Drop => "drop",
                });
            if let Some(ingress) = &rule.ingress {
                e.u64(d(sid::FIREWALL_INGRESS)).text(ingress);
            }
            if let Some(egress) = &rule.egress {
                e.u64(d(sid::FIREWALL_EGRESS)).text(egress);
            }
        }
    }
}

fn decode_value(table: u64, d: &mut Decoder<'_>) -> Result<Value, ModelError> {
    if matches!(
        table,
        sid::NAT
            | sid::FIREWALL_POLICY
            | sid::ICMP_ERRORS
            | sid::FIREWALL_RULE
            | sid::NAT_MAPPING
            | sid::PUNT
            | sid::SOURCE_PPPOE
            | sid::SOURCE_IPV4
            | sid::SOURCE_PREFIX
            | sid::SOURCE_IPV6
            | sid::SOURCE_DNS
            | sid::BRIDGE
            | sid::BRIDGE_PORT
            | sid::BRIDGE_MAC
            | sid::ETHERIP
            | sid::VXLAN
            | sid::SRV6_L2
            | sid::SRV6_EVPN
            | sid::SRV6_SID_COUNTERS
            | sid::COUNTER
            | sid::BRIDGE_LEARNED
            | sid::EVPN_MAC
            | sid::EVPN_FLOOD
            | sid::EVPN_NEIGHBOR
    ) {
        return decode_policy_value(table, d);
    }
    let members = d.map()?;
    let mut enabled = None;
    let mut mac = None;
    let mut mtu = None;
    let mut vrf = None;
    let mut parent = None;
    let mut vlan_id = None;
    let mut tunnel_local = None;
    let mut pppoe_parent = None;
    let mut pppoe_session = None;
    let mut pppoe_peer = None;
    let mut tcp_mss = None;
    let mut tunnel_remote = None;
    let mut prefix_len = None;
    let mut action = None;
    let mut srv6 = Srv6Members::default();
    for _ in 0..members {
        let member = table
            .checked_add(d.u64()?)
            .ok_or(ModelError::Invalid("member SID"))?;
        match member {
            sid::INTERFACE_ENABLED if table == sid::INTERFACE => put(&mut enabled, d.bool()?)?,
            sid::INTERFACE_PHYS_ADDRESS if table == sid::INTERFACE => {
                put(&mut mac, parse_mac(d.text()?)?)?;
            }
            sid::INTERFACE_MTU if table == sid::INTERFACE => {
                put(
                    &mut mtu,
                    u16::try_from(d.u64()?).map_err(|_| ModelError::Invalid("mtu"))?,
                )?;
            }
            sid::INTERFACE_BIND_NI_NAME if table == sid::INTERFACE => {
                put(&mut vrf, d.text()?.to_owned())?;
            }
            sid::INTERFACE_PARENT if table == sid::INTERFACE => {
                put(&mut parent, d.text()?.to_owned())?;
            }
            sid::INTERFACE_VLAN_ID if table == sid::INTERFACE => {
                put(
                    &mut vlan_id,
                    u16::try_from(d.u64()?).map_err(|_| ModelError::Invalid("VLAN ID"))?,
                )?;
            }
            sid::INTERFACE_PPPOE_PARENT if table == sid::INTERFACE => {
                put(&mut pppoe_parent, d.text()?.to_owned())?;
            }
            sid::INTERFACE_PPPOE_SESSION if table == sid::INTERFACE => {
                put(
                    &mut pppoe_session,
                    u16::try_from(d.u64()?).map_err(|_| ModelError::Invalid("PPPoE session"))?,
                )?;
            }
            sid::INTERFACE_PPPOE_PEER if table == sid::INTERFACE => {
                put(&mut pppoe_peer, parse_mac(d.text()?)?)?;
            }
            // One of the two, and `auto` only as true: left out means not lowered.
            sid::INTERFACE_TCP_MSS_AUTO if table == sid::INTERFACE => {
                if !d.bool()? {
                    return Err(ModelError::Invalid("tcp-mss"));
                }
                put(&mut tcp_mss, TcpMss::Auto)?;
            }
            sid::INTERFACE_TCP_MSS_LIMIT if table == sid::INTERFACE => {
                let limit = u16::try_from(d.u64()?)
                    .ok()
                    .filter(|&limit| limit != 0)
                    .ok_or(ModelError::Invalid("tcp-mss"))?;
                put(&mut tcp_mss, TcpMss::Limit(limit))?;
            }
            sid::INTERFACE_TUNNEL_LOCAL if table == sid::INTERFACE => {
                put(&mut tunnel_local, parse_ipv6(d.text()?)?)?;
            }
            sid::INTERFACE_TUNNEL_REMOTE if table == sid::INTERFACE => {
                put(&mut tunnel_remote, parse_ipv6(d.text()?)?)?;
            }
            sid::ROUTE_SRV6_BEHAVIOUR
            | sid::ROUTE_SRV6_VRF
            | sid::ROUTE_SRV6_INTERFACE
            | sid::ROUTE_SRV6_NEXT_HOP
            | sid::ROUTE_SRV6_SOURCE
            | sid::ROUTE_SRV6_SEGMENTS
            | sid::ROUTE_SRV6_REDUCED
            | sid::ROUTE_SRV6_CSID_BLOCK
            | sid::ROUTE_SRV6_CSID_LENGTH
                if table == sid::ROUTE =>
            {
                srv6.decode(member, d)?;
            }
            sid::ROUTE_LOOKUP_VRF if table == sid::ROUTE => {
                put(&mut action, RouteAction::LookupVrf(d.text()?.to_owned()))?;
            }
            sid::ADDRESS_PREFIX_LENGTH if table == sid::ADDRESS => {
                put(
                    &mut prefix_len,
                    u8::try_from(d.u64()?)
                        .ok()
                        .filter(|&len| len <= 128)
                        .ok_or(ModelError::Invalid("prefix length"))?,
                )?;
            }
            sid::ROUTE_NEXT_HOP if table == sid::ROUTE => {
                put(&mut action, decode_next_hops(d)?)?;
            }
            sid::ROUTE_LOCAL | sid::ROUTE_DISCARD | sid::ROUTE_REJECT if table == sid::ROUTE => {
                if !d.bool()? {
                    return Err(ModelError::Invalid("route action flag"));
                }
                put(
                    &mut action,
                    match member {
                        sid::ROUTE_LOCAL => RouteAction::Local,
                        sid::ROUTE_DISCARD => RouteAction::Discard,
                        _ => RouteAction::Reject,
                    },
                )?;
            }
            sid::NEIGHBOR_LINK_LAYER_ADDRESS if table == sid::NEIGHBOR => {
                put(&mut mac, parse_mac(d.text()?)?)?;
            }
            other => return Err(ModelError::UnknownMember(other)),
        }
    }
    match table {
        sid::INTERFACE => Ok(Value::Interface {
            enabled: enabled.unwrap_or(true),
            mac: mac.ok_or(ModelError::Missing("phys-address"))?,
            mtu: mtu.unwrap_or(1500),
            vrf: vrf.unwrap_or_else(|| DEFAULT_VRF.to_owned()),
            vlan: match (parent, vlan_id) {
                (Some(parent), Some(id)) => Some(Vlan { parent, id }),
                (None, None) => None,
                _ => return Err(ModelError::Missing("VLAN parent and ID together")),
            },
            tunnel: match (tunnel_local, tunnel_remote) {
                (Some(local), Some(remote)) => Some(Tunnel { local, remote }),
                (None, None) => None,
                _ => return Err(ModelError::Missing("tunnel local and remote together")),
            },
            pppoe: match (pppoe_parent, pppoe_session, pppoe_peer) {
                (Some(parent), Some(session), Some(peer)) => Some(Pppoe {
                    parent,
                    session,
                    peer,
                }),
                (None, None, None) => None,
                _ => {
                    return Err(ModelError::Missing(
                        "PPPoE parent, session and peer together",
                    ))
                }
            },
            tcp_mss: tcp_mss.unwrap_or_default(),
        }),
        sid::ADDRESS => Ok(Value::Address {
            prefix_len: prefix_len.ok_or(ModelError::Missing("prefix-length"))?,
        }),
        sid::ROUTE => {
            if let Some(srv6) = srv6.action()? {
                put(&mut action, srv6)?;
            }
            Ok(Value::Route(
                action.ok_or(ModelError::Missing("route action"))?,
            ))
        }
        sid::NEIGHBOR => Ok(Value::Neighbor {
            mac: mac.ok_or(ModelError::Missing("link-layer-address"))?,
        }),
        _ => Err(ModelError::WrongTable),
    }
}

fn encode_srv6_local(e: &mut Encoder, local: &Srv6Local) {
    let d = |member: u64| member - sid::ROUTE;
    e.u64(d(sid::ROUTE_SRV6_BEHAVIOUR)).text(&local.name());
    if let Srv6Local::End { flavors } | Srv6Local::EndX { flavors, .. } = local {
        if let Some(csid) = flavors.next_csid {
            e.u64(d(sid::ROUTE_SRV6_CSID_BLOCK))
                .u64(u64::from(csid.block))
                .u64(d(sid::ROUTE_SRV6_CSID_LENGTH))
                .u64(u64::from(csid.csid));
        }
    }
    match local {
        Srv6Local::End { .. } => {}
        Srv6Local::EndX {
            interface,
            next_hop,
            ..
        }
        | Srv6Local::EndDx6 {
            interface,
            next_hop,
        } => {
            e.u64(d(sid::ROUTE_SRV6_INTERFACE))
                .text(interface)
                .u64(d(sid::ROUTE_SRV6_NEXT_HOP))
                .text(IpText::of(*next_hop).as_str());
        }
        Srv6Local::EndDx4 {
            interface,
            next_hop,
        } => {
            e.u64(d(sid::ROUTE_SRV6_INTERFACE))
                .text(interface)
                .u64(d(sid::ROUTE_SRV6_NEXT_HOP))
                .text(&next_hop.to_string());
        }
        Srv6Local::EndDt4 { vrf } | Srv6Local::EndDt6 { vrf } | Srv6Local::EndDt46 { vrf } => {
            e.u64(d(sid::ROUTE_SRV6_VRF)).text(vrf);
        }
    }
}

fn encode_srv6_encap(e: &mut Encoder, encap: &Srv6Encap) {
    let d = |member: u64| member - sid::ROUTE;
    e.u64(d(sid::ROUTE_SRV6_SOURCE))
        .text(&encap.source.to_string())
        .u64(d(sid::ROUTE_SRV6_SEGMENTS))
        .array(encap.segments.len() as u64);
    for segment in &encap.segments {
        e.text(&segment.to_string());
    }
    e.u64(d(sid::ROUTE_SRV6_REDUCED)).bool(encap.reduced);
}

/// The SRv6 members of a route, as they are read.
#[derive(Default)]
struct Srv6Members {
    behaviour: Option<String>,
    vrf: Option<String>,
    interface: Option<String>,
    next_hop: Option<IpAddr>,
    source: Option<std::net::Ipv6Addr>,
    segments: Option<Vec<std::net::Ipv6Addr>>,
    reduced: Option<bool>,
    csid_block: Option<u8>,
    csid_length: Option<u8>,
}

impl Srv6Members {
    fn decode(&mut self, member: u64, d: &mut Decoder<'_>) -> Result<(), ModelError> {
        match member {
            sid::ROUTE_SRV6_BEHAVIOUR => put(&mut self.behaviour, d.text()?.to_owned()),
            sid::ROUTE_SRV6_VRF => put(&mut self.vrf, d.text()?.to_owned()),
            sid::ROUTE_SRV6_INTERFACE => put(&mut self.interface, d.text()?.to_owned()),
            sid::ROUTE_SRV6_NEXT_HOP => put(&mut self.next_hop, parse_ip(d.text()?)?),
            sid::ROUTE_SRV6_SOURCE => put(&mut self.source, parse_ipv6(d.text()?)?),
            sid::ROUTE_SRV6_REDUCED => put(&mut self.reduced, d.bool()?),
            sid::ROUTE_SRV6_CSID_BLOCK | sid::ROUTE_SRV6_CSID_LENGTH => {
                let bits = u8::try_from(d.u64()?)
                    .ok()
                    .filter(|b| *b <= 128)
                    .ok_or(ModelError::Invalid("CSID length"))?;
                if member == sid::ROUTE_SRV6_CSID_BLOCK {
                    put(&mut self.csid_block, bits)
                } else {
                    put(&mut self.csid_length, bits)
                }
            }
            _ => {
                let count = d.array()?;
                if count == 0 || count > SRV6_SEGMENTS_MAX as u64 {
                    return Err(ModelError::Invalid("number of SRv6 segments"));
                }
                let mut segments = Vec::new();
                for _ in 0..count {
                    segments.push(parse_ipv6(d.text()?)?);
                }
                put(&mut self.segments, segments)
            }
        }
    }

    /// The route action the members make, if any.
    fn action(self) -> Result<Option<RouteAction>, ModelError> {
        let local = self.behaviour.is_some()
            || self.vrf.is_some()
            || self.interface.is_some()
            || self.next_hop.is_some()
            || self.csid_block.is_some()
            || self.csid_length.is_some();
        let encap = self.source.is_some() || self.segments.is_some() || self.reduced.is_some();
        if local && encap {
            return Err(ModelError::Invalid("duplicate member"));
        }
        if encap {
            return Ok(Some(RouteAction::Srv6Encap(Srv6Encap {
                source: self.source.ok_or(ModelError::Missing("source-address"))?,
                segments: self.segments.ok_or(ModelError::Missing("segment"))?,
                reduced: self.reduced.unwrap_or(false),
            })));
        }
        if !local {
            return Ok(None);
        }
        let behaviour = self.behaviour.ok_or(ModelError::Missing("behavior"))?;
        let (name, mut flavors) =
            Srv6Flavors::parse(&behaviour).ok_or(ModelError::Invalid("SRv6 behavior"))?;
        // NEXT-CSID's structure, and only with it.
        flavors.next_csid = match (flavors.next_csid, self.csid_block, self.csid_length) {
            (Some(_), Some(block), Some(csid)) => Some(Srv6Csid { block, csid }),
            (None, None, None) => None,
            _ => return Err(ModelError::Invalid("NEXT-CSID and its lengths")),
        };
        let flavored = flavors != Srv6Flavors::default();
        let local = match (name, self.vrf, self.interface, self.next_hop) {
            ("End", None, None, None) => Srv6Local::End { flavors },
            ("End.X", None, Some(interface), Some(IpAddr::V6(next_hop))) => Srv6Local::EndX {
                interface,
                next_hop,
                flavors,
            },
            _ if flavored => return Err(ModelError::Invalid("SRv6 behavior and its members")),
            ("End.DX6", None, Some(interface), Some(IpAddr::V6(next_hop))) => Srv6Local::EndDx6 {
                interface,
                next_hop,
            },
            ("End.DX4", None, Some(interface), Some(IpAddr::V4(next_hop))) => Srv6Local::EndDx4 {
                interface,
                next_hop,
            },
            ("End.DT4", Some(vrf), None, None) => Srv6Local::EndDt4 { vrf },
            ("End.DT6", Some(vrf), None, None) => Srv6Local::EndDt6 { vrf },
            ("End.DT46", Some(vrf), None, None) => Srv6Local::EndDt46 { vrf },
            _ => return Err(ModelError::Invalid("SRv6 behavior and its members")),
        };
        Ok(Some(RouteAction::Srv6Local(local)))
    }
}

/// Next hops that all name their interface ([`RouteAction::Forward`]), or that all
/// give only an address ([`RouteAction::Gateways`]).
fn decode_next_hops(d: &mut Decoder<'_>) -> Result<RouteAction, ModelError> {
    let count = d.array()?;
    if count == 0 {
        return Err(ModelError::Missing("next-hop"));
    }
    let mut hops = Vec::new();
    let mut gateways = Vec::new();
    for _ in 0..count {
        let members = d.map()?;
        let mut interface = None;
        let mut address = None;
        for _ in 0..members {
            let member = sid::ROUTE_NEXT_HOP
                .checked_add(d.u64()?)
                .ok_or(ModelError::Invalid("member SID"))?;
            match member {
                sid::NEXT_HOP_INTERFACE => put(&mut interface, d.text()?.to_owned())?,
                sid::NEXT_HOP_ADDRESS => put(&mut address, parse_ip(d.text()?)?)?,
                other => return Err(ModelError::UnknownMember(other)),
            }
        }
        match (interface, address) {
            (Some(interface), address) => hops.push(NextHop { interface, address }),
            (None, Some(address)) => gateways.push(address),
            (None, None) => return Err(ModelError::Missing("outgoing-interface")),
        }
    }
    match (hops.is_empty(), gateways.is_empty()) {
        (false, true) => Ok(RouteAction::Forward(hops)),
        (true, false) => Ok(RouteAction::Gateways(gateways)),
        _ => Err(ModelError::Invalid(
            "next hops with and without an outgoing interface",
        )),
    }
}

/// Stores a member, refusing a second value for the same member (RFC 8949
/// section 5.6: duplicate map keys) or a second route action.
fn put<T>(slot: &mut Option<T>, value: T) -> Result<(), ModelError> {
    if slot.is_some() {
        return Err(ModelError::Invalid("duplicate member"));
    }
    *slot = Some(value);
    Ok(())
}

/// The longest prefix of the address's family.
pub fn max_len(address: &IpAddr) -> u8 {
    if address.is_ipv4() {
        32
    } else {
        128
    }
}

/// `address` with the bits after the first `len` cleared.
pub fn network(address: IpAddr, len: u8) -> IpAddr {
    match address {
        IpAddr::V4(a) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(len.min(32)))
                .unwrap_or(0);
            IpAddr::V4((u32::from(a) & mask).into())
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(len.min(128)))
                .unwrap_or(0);
            IpAddr::V6((u128::from(a) & mask).into())
        }
    }
}

/// The text of an IP address (RFC 5952 for IPv6, dotted decimal for IPv4), or of
/// a prefix, made on the stack: tables of many routes are written and read as
/// text, address by address.
struct IpText {
    bytes: [u8; IpText::CAPACITY],
    len: usize,
}

impl IpText {
    /// The longest IPv6 text (with an IPv4 tail) and `/128`.
    const CAPACITY: usize = 45 + 4;

    fn of(address: impl Into<IpAddr>) -> Self {
        let mut text = Self {
            bytes: [0; Self::CAPACITY],
            len: 0,
        };
        match address.into() {
            IpAddr::V4(address) => {
                for (at, octet) in address.octets().into_iter().enumerate() {
                    if at > 0 {
                        text.push(b'.');
                    }
                    text.decimal(octet);
                }
            }
            IpAddr::V6(address) => {
                use std::fmt::Write;
                // The standard library's text is RFC 5952's.
                write!(text, "{address}").expect("an IPv6 text fits");
            }
        }
        text
    }

    fn prefix(address: IpAddr, len: u8) -> Self {
        let mut text = Self::of(address);
        text.push(b'/');
        text.decimal(len);
        text
    }

    fn push(&mut self, byte: u8) {
        self.bytes[self.len] = byte;
        self.len += 1;
    }

    fn decimal(&mut self, value: u8) {
        if value >= 100 {
            self.push(b'0' + value / 100);
        }
        if value >= 10 {
            self.push(b'0' + value / 10 % 10);
        }
        self.push(b'0' + value % 10);
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).expect("ASCII")
    }
}

impl std::fmt::Write for IpText {
    fn write_str(&mut self, part: &str) -> std::fmt::Result {
        let end = self.len + part.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(std::fmt::Error)?
            .copy_from_slice(part.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// An IP address in the canonical text of RFC 5952 (for IPv6) or dotted decimal.
fn parse_ip(text: &str) -> Result<IpAddr, ModelError> {
    let address: IpAddr = text
        .parse()
        .map_err(|_| ModelError::Invalid("IP address"))?;
    // One spelling per address, so that keys compare equal (RFC 5952 section 4).
    // Every IPv4 address the parser takes is in its one spelling already: it
    // refuses leading zeros and anything but four decimal numbers.
    if address.is_ipv6() && IpText::of(address).as_str() != text {
        return Err(ModelError::Invalid("IP address (not canonical)"));
    }
    Ok(address)
}

fn parse_ipv6(text: &str) -> Result<std::net::Ipv6Addr, ModelError> {
    match parse_ip(text)? {
        IpAddr::V6(address) => Ok(address),
        IpAddr::V4(_) => Err(ModelError::Invalid("IPv6 address")),
    }
}

fn parse_prefix(text: &str) -> Result<(IpAddr, u8), ModelError> {
    let (address, len) = text.split_once('/').ok_or(ModelError::Invalid("prefix"))?;
    let address = parse_ip(address)?;
    let canonical = !len.is_empty()
        && len.bytes().all(|b| b.is_ascii_digit())
        && (len == "0" || !len.starts_with('0'));
    if !canonical {
        return Err(ModelError::Invalid("prefix length"));
    }
    let len: u8 = len
        .parse()
        .ok()
        .filter(|&len| len <= max_len(&address))
        .ok_or(ModelError::Invalid("prefix length"))?;
    if network(address, len) != address {
        return Err(ModelError::Invalid("prefix (host bits set)"));
    }
    Ok((address, len))
}

/// Formats a MAC address as YANG `phys-address`: lower-case hex pairs and colons.
pub fn format_mac(mac: &[u8; 6]) -> String {
    let parts: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
    parts.join(":")
}

/// An interface, address, route, neighbor or bridge entry as a line of text for a person
/// (`ruster show`); `None` for the other tables.
pub fn entry_line(key: &Key, value: &Value) -> Option<String> {
    let line = match (key, value) {
        (
            Key::Interface { name },
            Value::Interface {
                enabled,
                mac,
                mtu,
                vrf,
                vlan,
                tunnel,
                pppoe,
                tcp_mss,
            },
        ) => format!(
            "interface {name} {} mac {} mtu {mtu} vrf {vrf}{}{}{}{}",
            if *enabled { "up" } else { "down" },
            format_mac(mac),
            vlan.as_ref()
                .map(|v| format!(" vlan {} on {}", v.id, v.parent))
                .unwrap_or_default(),
            tunnel
                .as_ref()
                .map(|t| format!(" tunnel {} to {}", t.local, t.remote))
                .unwrap_or_default(),
            pppoe
                .as_ref()
                .map(|p| format!(
                    " pppoe session {} on {} to {}",
                    p.session,
                    p.parent,
                    format_mac(&p.peer)
                ))
                .unwrap_or_default(),
            match tcp_mss {
                TcpMss::Off => String::new(),
                TcpMss::Auto => " tcp-mss auto".to_owned(),
                TcpMss::Limit(limit) => format!(" tcp-mss {limit}"),
            }
        ),
        (Key::Address { interface, address }, Value::Address { prefix_len }) => {
            format!("address {interface} {address}/{prefix_len}")
        }
        (Key::Route { vrf, prefix, len }, Value::Route(action)) => {
            let action = match action {
                RouteAction::Forward(hops) => hops
                    .iter()
                    .map(|hop| match hop.address {
                        Some(via) => format!("via {via} dev {}", hop.interface),
                        None => format!("dev {}", hop.interface),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                RouteAction::Gateways(gateways) => gateways
                    .iter()
                    .map(|via| format!("via {via}"))
                    .collect::<Vec<_>>()
                    .join(", "),
                RouteAction::Local => "local".into(),
                RouteAction::Discard => "discard".into(),
                RouteAction::Reject => "reject".into(),
                RouteAction::LookupVrf(other) => format!("lookup-vrf {other}"),
                RouteAction::Srv6Local(local) => match local {
                    Srv6Local::End { .. } => format!("srv6 {}", local.name()),
                    Srv6Local::EndX {
                        interface,
                        next_hop,
                        ..
                    } => format!("srv6 {} via {next_hop} dev {interface}", local.name()),
                    Srv6Local::EndDx6 {
                        interface,
                        next_hop,
                    } => format!("srv6 End.DX6 via {next_hop} dev {interface}"),
                    Srv6Local::EndDx4 {
                        interface,
                        next_hop,
                    } => format!("srv6 End.DX4 via {next_hop} dev {interface}"),
                    Srv6Local::EndDt4 { vrf }
                    | Srv6Local::EndDt6 { vrf }
                    | Srv6Local::EndDt46 { vrf } => {
                        format!("srv6 {} vrf {vrf}", local.name())
                    }
                },
                RouteAction::Srv6Encap(encap) => format!(
                    "encap srv6{} from {} segs {}",
                    if encap.reduced { " reduced" } else { "" },
                    encap.source,
                    encap
                        .segments
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            };
            format!("route {vrf} {prefix}/{len} {action}")
        }
        (Key::Neighbor { interface, address }, Value::Neighbor { mac }) => {
            format!("neighbor {interface} {address} {}", format_mac(mac))
        }
        (
            Key::Bridge { name },
            Value::Bridge {
                aging_s,
                max_learned,
            },
        ) => format!("bridge {name} aging {aging_s} max-learned {max_learned}"),
        (Key::BridgePort { interface }, Value::BridgePort { bridge }) => {
            format!("bridge-port {interface} bridge {bridge}")
        }
        (Key::BridgeMac { bridge, mac }, Value::BridgeMac { interface, vtep }) => {
            let vtep = vtep.map(|v| format!(" vtep {v}")).unwrap_or_default();
            format!("bridge-mac {bridge} {} {interface}{vtep}", format_mac(mac))
        }
        (Key::BridgeLearned { bridge, mac }, Value::BridgeMac { interface, vtep }) => {
            let vtep = vtep.map(|v| format!(" vtep {v}")).unwrap_or_default();
            format!(
                "bridge-learned {bridge} {} {interface}{vtep}",
                format_mac(mac)
            )
        }
        (Key::EtherIp { interface }, Value::EtherIp { local, remote }) => {
            format!("etherip {interface} {local} to {remote}")
        }
        (Key::Srv6SidCounters { prefix, len }, Value::Srv6SidCounters { packets, bytes }) => {
            format!("srv6-sid {prefix}/{len} packets {packets} bytes {bytes}")
        }
        (Key::Counter { group, name }, Value::Counter(value)) => {
            format!("{group} {name} {value}")
        }
        (Key::EvpnMac { vni, mac }, Value::EvpnMac { vtep }) => {
            format!("evpn-mac vni {vni} {} vtep {vtep}", format_mac(mac))
        }
        (Key::EvpnFlood { vni, vtep }, Value::EvpnFlood) => {
            format!("evpn-flood vni {vni} vtep {vtep}")
        }
        (Key::EvpnNeighbor { vni, address }, Value::EvpnNeighbor { mac, router }) => {
            let router = if *router { " router" } else { "" };
            format!(
                "evpn-neighbor vni {vni} {address} {}{router}",
                format_mac(mac)
            )
        }
        (
            Key::Srv6Evpn { interface },
            Value::Srv6Evpn {
                source,
                vni,
                unicast,
                multicast,
            },
        ) => {
            format!("srv6-evpn {interface} vni {vni} dt2u {unicast} dt2m {multicast} from {source}")
        }
        (
            Key::Srv6L2 { interface },
            Value::Srv6L2 {
                source,
                sid,
                segments,
                reduced,
            },
        ) => {
            let segments: Vec<String> = segments.iter().map(ToString::to_string).collect();
            format!(
                "srv6-l2 {interface} sid {sid} encap{} from {source} segs {}",
                if *reduced { " reduced" } else { "" },
                segments.join(",")
            )
        }
        (
            Key::Vxlan { interface },
            Value::Vxlan {
                vni,
                local,
                remotes,
                port,
                underlay_vrf,
            },
        ) => {
            let remotes: Vec<String> = remotes.iter().map(ToString::to_string).collect();
            let port = if *port == VXLAN_PORT {
                String::new()
            } else {
                format!(" port {port}")
            };
            let vrf = if underlay_vrf == DEFAULT_VRF {
                String::new()
            } else {
                format!(" underlay-vrf {underlay_vrf}")
            };
            format!(
                "vxlan {interface} vni {vni}{port}{vrf} {local} to {}",
                remotes.join(" ")
            )
        }
        _ => return None,
    };
    Some(line)
}

pub fn parse_mac(text: &str) -> Result<[u8; 6], ModelError> {
    let invalid = ModelError::Invalid("MAC address");
    let mut mac = [0; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        let part = parts.next().ok_or(invalid)?;
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid);
        }
        *byte = u8::from_str_radix(part, 16).map_err(|_| invalid)?;
    }
    if parts.next().is_some() {
        return Err(invalid);
    }
    Ok(mac)
}

/// The notification the FE sends when a packet's next hop is not in the neighbor
/// table: `{RESOLVE_REQUEST: {1: interface, 2: address}}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveRequest {
    pub interface: String,
    pub address: IpAddr,
}

impl ResolveRequest {
    pub fn encode(&self, e: &mut Encoder<'_>) {
        e.map(1)
            .u64(sid::RESOLVE_REQUEST)
            .map(2)
            .u64(sid::RESOLVE_REQUEST_INTERFACE - sid::RESOLVE_REQUEST)
            .text(&self.interface)
            .u64(sid::RESOLVE_REQUEST_ADDRESS - sid::RESOLVE_REQUEST)
            .text(IpText::of(self.address).as_str());
    }

    pub fn decode(d: &mut Decoder<'_>) -> Result<Self, ModelError> {
        if d.map()? != 1 || d.u64()? != sid::RESOLVE_REQUEST {
            return Err(ModelError::Invalid("resolve request"));
        }
        let members = d.map()?;
        let mut interface = None;
        let mut address = None;
        for _ in 0..members {
            match sid::RESOLVE_REQUEST.checked_add(d.u64()?) {
                Some(sid::RESOLVE_REQUEST_INTERFACE) => {
                    put(&mut interface, d.text()?.to_owned())?;
                }
                Some(sid::RESOLVE_REQUEST_ADDRESS) => put(&mut address, parse_ip(d.text()?)?)?,
                Some(other) => return Err(ModelError::UnknownMember(other)),
                None => return Err(ModelError::Invalid("member SID")),
            }
        }
        Ok(Self {
            interface: interface.ok_or(ModelError::Missing("interface"))?,
            address: address.ok_or(ModelError::Missing("address"))?,
        })
    }
}

/// A member of a NAT or firewall value: text or an unsigned integer.
enum Member {
    Text(String),
    Uint(u64),
    Bool(bool),
    List(Vec<String>),
}

fn decode_policy_value(table: u64, d: &mut Decoder<'_>) -> Result<Value, ModelError> {
    let members = d.map()?;
    let mut got: std::collections::BTreeMap<u64, Member> = std::collections::BTreeMap::new();
    for _ in 0..members {
        let member = table
            .checked_add(d.u64()?)
            .ok_or(ModelError::Invalid("member SID"))?;
        let value = match d.peek_kind()? {
            Kind::Text => Member::Text(d.text()?.to_owned()),
            Kind::Unsigned => Member::Uint(d.u64()?),
            Kind::Bool => Member::Bool(d.bool()?),
            Kind::Array => {
                let len = d.array()?;
                if len > MEMBER_LIST_MAX {
                    return Err(ModelError::Invalid("member list"));
                }
                let mut list = Vec::new();
                for _ in 0..len {
                    list.push(d.text()?.to_owned());
                }
                Member::List(list)
            }
            _ => return Err(ModelError::Invalid("member value")),
        };
        if got.insert(member, value).is_some() {
            return Err(ModelError::Invalid("duplicate member"));
        }
    }
    let mut text = |sid: u64, what: &'static str| match got.remove(&sid) {
        Some(Member::Text(t)) => Ok(Some(t)),
        Some(_) => Err(ModelError::Invalid(what)),
        None => Ok(None),
    };
    let value = if table == sid::PUNT {
        decode_punt(&mut got)?
    } else if table == sid::BRIDGE {
        let mut number = |member: u64, what: &'static str| match got.remove(&member) {
            Some(Member::Uint(n)) => u32::try_from(n).map_err(|_| ModelError::Invalid(what)),
            Some(_) => Err(ModelError::Invalid(what)),
            None => Err(ModelError::Missing(what)),
        };
        Value::Bridge {
            aging_s: number(sid::BRIDGE_AGING_TIME, "aging-time")?,
            max_learned: number(sid::BRIDGE_MAX_LEARNED, "max-learned")?,
        }
    } else if table == sid::BRIDGE_PORT {
        Value::BridgePort {
            bridge: text(sid::BRIDGE_PORT_BRIDGE, "bridge-name")?
                .ok_or(ModelError::Missing("bridge-name"))?,
        }
    } else if table == sid::BRIDGE_MAC || table == sid::BRIDGE_LEARNED {
        // A learned entry has a static entry's members, at the same offsets.
        Value::BridgeMac {
            interface: text(table + 1, "port")?.ok_or(ModelError::Missing("port"))?,
            vtep: text(table + 2, "vtep")?.map(|t| parse_ip(&t)).transpose()?,
        }
    } else if table == sid::ETHERIP {
        let mut address = |member: u64, what: &'static str| {
            parse_ip(&text(member, what)?.ok_or(ModelError::Missing(what))?)
        };
        Value::EtherIp {
            local: address(sid::ETHERIP_LOCAL, "local")?,
            remote: address(sid::ETHERIP_REMOTE, "remote")?,
        }
    } else if table == sid::EVPN_MAC {
        Value::EvpnMac {
            vtep: parse_ip(&text(sid::EVPN_MAC_VTEP, "vtep")?.ok_or(ModelError::Missing("vtep"))?)?,
        }
    } else if table == sid::EVPN_FLOOD {
        Value::EvpnFlood
    } else if table == sid::EVPN_NEIGHBOR {
        let mac =
            parse_mac(&text(sid::EVPN_NEIGHBOR_MAC, "mac")?.ok_or(ModelError::Missing("mac"))?)?;
        let router = match got.remove(&sid::EVPN_NEIGHBOR_ROUTER) {
            Some(Member::Bool(on)) => on,
            Some(_) => return Err(ModelError::Invalid("router")),
            None => false,
        };
        Value::EvpnNeighbor { mac, router }
    } else if table == sid::COUNTER {
        match got.remove(&sid::COUNTER_VALUE) {
            Some(Member::Uint(value)) => Value::Counter(value),
            Some(_) => return Err(ModelError::Invalid("value")),
            None => return Err(ModelError::Missing("value")),
        }
    } else if table == sid::SRV6_SID_COUNTERS {
        let mut count = |member: u64, what: &'static str| match got.remove(&member) {
            Some(Member::Uint(n)) => Ok(n),
            Some(_) => Err(ModelError::Invalid(what)),
            None => Err(ModelError::Missing(what)),
        };
        Value::Srv6SidCounters {
            packets: count(sid::SRV6_SID_PACKETS, "packets")?,
            bytes: count(sid::SRV6_SID_BYTES, "bytes")?,
        }
    } else if table == sid::SRV6_EVPN {
        let mut address = |member: u64, what: &'static str| {
            parse_ipv6(&text(member, what)?.ok_or(ModelError::Missing(what))?)
        };
        let source = address(sid::SRV6_EVPN_SOURCE, "source-address")?;
        let unicast = address(sid::SRV6_EVPN_UNICAST, "unicast-sid")?;
        let multicast = address(sid::SRV6_EVPN_MULTICAST, "multicast-sid")?;
        let vni = match got.remove(&sid::SRV6_EVPN_VNI) {
            Some(Member::Uint(n)) => u32::try_from(n).map_err(|_| ModelError::Invalid("VNI"))?,
            Some(_) => return Err(ModelError::Invalid("VNI")),
            None => return Err(ModelError::Missing("vni")),
        };
        Value::Srv6Evpn {
            source,
            vni,
            unicast,
            multicast,
        }
    } else if table == sid::SRV6_L2 {
        let mut address = |member: u64, what: &'static str| {
            parse_ipv6(&text(member, what)?.ok_or(ModelError::Missing(what))?)
        };
        let source = address(sid::SRV6_L2_SOURCE, "source-address")?;
        let sid = address(sid::SRV6_L2_SID, "sid")?;
        let segments = match got.remove(&sid::SRV6_L2_SEGMENTS) {
            Some(Member::List(list)) => list
                .iter()
                .map(|t| parse_ipv6(t))
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(ModelError::Invalid("segment")),
            None => return Err(ModelError::Missing("segment")),
        };
        let reduced = match got.remove(&sid::SRV6_L2_REDUCED) {
            Some(Member::Bool(b)) => b,
            Some(_) => return Err(ModelError::Invalid("reduced")),
            None => false,
        };
        Value::Srv6L2 {
            source,
            sid,
            segments,
            reduced,
        }
    } else if table == sid::VXLAN {
        let local =
            parse_ip(&text(sid::VXLAN_LOCAL, "local")?.ok_or(ModelError::Missing("local"))?)?;
        let underlay_vrf =
            text(sid::VXLAN_VRF, "underlay-vrf")?.unwrap_or_else(|| DEFAULT_VRF.to_owned());
        let vni = match got.remove(&sid::VXLAN_VNI) {
            Some(Member::Uint(n)) => u32::try_from(n).map_err(|_| ModelError::Invalid("VNI"))?,
            Some(_) => return Err(ModelError::Invalid("VNI")),
            None => return Err(ModelError::Missing("vni")),
        };
        let remotes = match got.remove(&sid::VXLAN_REMOTE) {
            Some(Member::List(list)) => list
                .iter()
                .map(|t| parse_ip(t))
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(ModelError::Invalid("remote")),
            None => return Err(ModelError::Missing("remote")),
        };
        // Written by every ruster that has it; one from before gave none.
        let port = match got.remove(&sid::VXLAN_PORT) {
            Some(Member::Uint(n)) => u16::try_from(n)
                .ok()
                .filter(|p| *p != 0)
                .ok_or(ModelError::Invalid("port"))?,
            Some(_) => return Err(ModelError::Invalid("port")),
            None => VXLAN_PORT,
        };
        Value::Vxlan {
            vni,
            local,
            remotes,
            port,
            underlay_vrf,
        }
    } else if matches!(
        table,
        sid::SOURCE_PPPOE
            | sid::SOURCE_IPV4
            | sid::SOURCE_PREFIX
            | sid::SOURCE_IPV6
            | sid::SOURCE_DNS
    ) {
        decode_source(table, &mut got)?
    } else if table == sid::ICMP_ERRORS {
        let mut number = |member: u64, what: &'static str| match got.remove(&member) {
            Some(Member::Uint(n)) => u32::try_from(n)
                .ok()
                .filter(|&n| n > 0)
                .ok_or(ModelError::Invalid(what)),
            Some(_) => Err(ModelError::Invalid(what)),
            None => Err(ModelError::Missing(what)),
        };
        Value::IcmpErrors {
            ipv4_interval_ms: number(sid::ICMP_ERRORS_IPV4_INTERVAL, "ipv4-interval")?,
            ipv6_burst: number(sid::ICMP_ERRORS_IPV6_BURST, "ipv6-burst")?,
            ipv6_interval_ms: number(sid::ICMP_ERRORS_IPV6_INTERVAL, "ipv6-interval")?,
        }
    } else if table == sid::NAT_MAPPING {
        let internal = match parse_prefix(
            &text(sid::NAT_MAPPING_INTERNAL_ADDRESS, "internal-src-address")?
                .ok_or(ModelError::Missing("internal-src-address"))?,
        )? {
            (IpAddr::V4(address), 32) => address,
            _ => return Err(ModelError::Invalid("internal-src-address")),
        };
        let mut number = |member: u64, what: &'static str| match got.remove(&member) {
            Some(Member::Uint(n)) => u16::try_from(n).map_err(|_| ModelError::Invalid(what)),
            Some(_) => Err(ModelError::Invalid(what)),
            None => Err(ModelError::Missing(what)),
        };
        let protocol = match number(sid::NAT_MAPPING_PROTOCOL, "transport-protocol")? {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            _ => return Err(ModelError::Invalid("transport-protocol")),
        };
        Value::NatMapping(NatMapping {
            protocol,
            internal,
            internal_port: number(sid::NAT_MAPPING_INTERNAL_PORT, "internal-src-port")?,
            external_port: number(sid::NAT_MAPPING_EXTERNAL_PORT, "external-src-port")?,
        })
    } else if table == sid::FIREWALL_POLICY {
        let filtering = match text(sid::FIREWALL_POLICY_FILTERING, "filtering-type")? {
            Some(name) => {
                NatFiltering::from_name(&name).ok_or(ModelError::Invalid("filtering-type"))?
            }
            None => NatFiltering::default(),
        };
        let outside = match got.remove(&sid::FIREWALL_POLICY_OUTSIDE) {
            Some(Member::List(list)) => list,
            Some(_) => return Err(ModelError::Invalid("outside")),
            None => Vec::new(),
        };
        Value::FirewallPolicy { filtering, outside }
    } else if table == sid::NAT {
        let inside = text(sid::NAT_INSIDE, "inside")?.ok_or(ModelError::Missing("inside"))?;
        let outside = text(sid::NAT_OUTSIDE, "outside")?.ok_or(ModelError::Missing("outside"))?;
        let external = match text(sid::NAT_EXTERNAL, "external")? {
            Some(t) => Some(
                t.parse()
                    .map_err(|_| ModelError::Invalid("external address"))?,
            ),
            None => None,
        };
        // Left out: endpoint-independent, the default.
        let filtering = match text(sid::NAT_FILTERING, "filtering-type")? {
            Some(name) => {
                NatFiltering::from_name(&name).ok_or(ModelError::Invalid("filtering-type"))?
            }
            None => NatFiltering::default(),
        };
        // Left out: on, the default.
        let ipv4_id_rate_limit = match got.remove(&sid::NAT_IPV4_ID_RATE_LIMIT) {
            None => true,
            Some(Member::Bool(on)) => on,
            Some(_) => return Err(ModelError::Invalid("ipv4-id-rate-limit")),
        };
        // Left out: 0, no limit.
        let limit = |got: &mut std::collections::BTreeMap<u64, Member>,
                     member: u64,
                     what: &'static str| match got.remove(&member) {
            Some(Member::Uint(n)) => u16::try_from(n).map_err(|_| ModelError::Invalid(what)),
            Some(_) => Err(ModelError::Invalid(what)),
            None => Ok(0),
        };
        let ports_per_host = limit(&mut got, sid::NAT_PORTS_PER_HOST, "ports-per-host")?;
        let state_per_host = limit(&mut got, sid::NAT_STATE_PER_HOST, "state-per-host")?;
        let range = (
            port(&mut got, sid::NAT_FIRST_PORT)?,
            port(&mut got, sid::NAT_LAST_PORT)?,
        );
        let set = (
            port(&mut got, sid::NAT_PSID_OFFSET)?,
            port(&mut got, sid::NAT_PSID_LENGTH)?,
            port(&mut got, sid::NAT_PSID)?,
        );
        let ports = match (range, set) {
            ((Some(first), Some(last)), (None, None, None)) => NatPorts::Range { first, last },
            ((None, None), (Some(offset), Some(length), Some(psid))) => NatPorts::Psid {
                offset: u8::try_from(offset).map_err(|_| ModelError::Invalid("PSID offset"))?,
                length: u8::try_from(length).map_err(|_| ModelError::Invalid("PSID length"))?,
                psid,
            },
            _ => return Err(ModelError::Missing("a port range or a PSID")),
        };
        Value::Nat(Nat {
            inside,
            outside,
            external,
            ports,
            filtering,
            ipv4_id_rate_limit,
            ports_per_host,
            state_per_host,
        })
    } else {
        let ingress = text(sid::FIREWALL_INGRESS, "ingress")?;
        let egress = text(sid::FIREWALL_EGRESS, "egress")?;
        let prefix = |t: Option<String>, what: &'static str| -> Result<(IpAddr, u8), ModelError> {
            parse_prefix(&t.ok_or(ModelError::Missing(what))?)
        };
        let source = prefix(text(sid::FIREWALL_SOURCE, "source")?, "source")?;
        let destination = prefix(
            text(sid::FIREWALL_DESTINATION, "destination")?,
            "destination",
        )?;
        let protocol = match text(sid::FIREWALL_PROTOCOL, "protocol")?.as_deref() {
            Some("tcp") => Protocol::Tcp,
            Some("udp") => Protocol::Udp,
            Some("icmp") => Protocol::Icmp,
            Some("icmpv6") => Protocol::Icmpv6,
            _ => return Err(ModelError::Invalid("protocol")),
        };
        let action = match text(sid::FIREWALL_ACTION, "action")?.as_deref() {
            Some("accept") => FirewallAction::Accept,
            Some("drop") => FirewallAction::Drop,
            _ => return Err(ModelError::Invalid("action")),
        };
        let range = |got: &mut std::collections::BTreeMap<u64, Member>,
                     low,
                     high|
         -> Result<(u16, u16), ModelError> {
            Ok((
                port(got, low)?.ok_or(ModelError::Missing("port"))?,
                port(got, high)?.ok_or(ModelError::Missing("port"))?,
            ))
        };
        let source_ports = range(
            &mut got,
            sid::FIREWALL_SOURCE_PORT_LOW,
            sid::FIREWALL_SOURCE_PORT_HIGH,
        )?;
        let destination_ports = range(
            &mut got,
            sid::FIREWALL_DESTINATION_PORT_LOW,
            sid::FIREWALL_DESTINATION_PORT_HIGH,
        )?;
        Value::FirewallRule(FirewallRule {
            ingress,
            egress,
            source,
            destination,
            protocol,
            source_ports,
            destination_ports,
            action,
        })
    };
    if let Some((&unknown, _)) = got.iter().next() {
        return Err(ModelError::UnknownMember(unknown));
    }
    Ok(value)
}

/// A source's value: every member must be there.
fn decode_source(
    table: u64,
    got: &mut std::collections::BTreeMap<u64, Member>,
) -> Result<Value, ModelError> {
    let mut number = |member: u64, what: &'static str| match got.remove(&member) {
        Some(Member::Uint(n)) => Ok(n),
        Some(_) => Err(ModelError::Invalid(what)),
        None => Err(ModelError::Missing(what)),
    };
    let lifetime_sid = match table {
        sid::SOURCE_PPPOE => sid::SOURCE_PPPOE_LIFETIME,
        sid::SOURCE_PREFIX => sid::SOURCE_PREFIX_LIFETIME,
        sid::SOURCE_IPV6 => sid::SOURCE_IPV6_LIFETIME,
        sid::SOURCE_DNS => sid::SOURCE_DNS_LIFETIME,
        _ => sid::SOURCE_IPV4_LIFETIME,
    };
    let lifetime = u32::try_from(number(lifetime_sid, "lifetime")?)
        .map_err(|_| ModelError::Invalid("lifetime"))?;
    if table == sid::SOURCE_PPPOE {
        let session = u16::try_from(number(sid::SOURCE_PPPOE_SESSION, "session-id")?)
            .map_err(|_| ModelError::Invalid("session-id"))?;
        let mtu = u16::try_from(number(sid::SOURCE_PPPOE_MTU, "mtu")?)
            .map_err(|_| ModelError::Invalid("mtu"))?;
        let peer = match got.remove(&sid::SOURCE_PPPOE_PEER) {
            Some(Member::Text(text)) => parse_mac(&text)?,
            Some(_) => return Err(ModelError::Invalid("peer-address")),
            None => return Err(ModelError::Missing("peer-address")),
        };
        return Ok(Value::SourcePppoe {
            session,
            peer,
            mtu,
            lifetime,
        });
    }
    if table == sid::SOURCE_DNS {
        let servers = match got.remove(&sid::SOURCE_DNS_ADDRESS) {
            Some(Member::List(list)) => list
                .iter()
                .map(|text| parse_ip(text))
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(ModelError::Invalid("address")),
            None => return Err(ModelError::Missing("address")),
        };
        return Ok(Value::SourceDns { servers, lifetime });
    }
    if table == sid::SOURCE_PREFIX || table == sid::SOURCE_IPV6 {
        let (address_sid, len_sid) = if table == sid::SOURCE_PREFIX {
            (sid::SOURCE_PREFIX_PREFIX, sid::SOURCE_PREFIX_PREFIX_LENGTH)
        } else {
            (sid::SOURCE_IPV6_ADDRESS, sid::SOURCE_IPV6_PREFIX_LENGTH)
        };
        let prefix_len = u8::try_from(number(len_sid, "prefix-length")?)
            .map_err(|_| ModelError::Invalid("prefix length"))?;
        let lifetimes = if table == sid::SOURCE_PREFIX {
            let mut seconds = |member: u64, what: &'static str| {
                u32::try_from(number(member, what)?).map_err(|_| ModelError::Invalid(what))
            };
            Some((
                seconds(sid::SOURCE_PREFIX_PREFERRED, "preferred-lifetime")?,
                seconds(sid::SOURCE_PREFIX_VALID, "valid-lifetime")?,
            ))
        } else {
            None
        };
        let address = match got.remove(&address_sid) {
            Some(Member::Text(text)) => match parse_ip(&text)? {
                IpAddr::V6(address) => address,
                IpAddr::V4(_) => return Err(ModelError::Invalid("IPv6 address")),
            },
            Some(_) => return Err(ModelError::Invalid("address")),
            None => return Err(ModelError::Missing("address")),
        };
        return Ok(match lifetimes {
            Some((preferred, valid)) => Value::SourcePrefix {
                prefix: address,
                prefix_len,
                preferred,
                valid,
                lifetime,
            },
            None => Value::SourceIpv6 {
                address,
                prefix_len,
                lifetime,
            },
        });
    }
    let prefix_len = u8::try_from(number(sid::SOURCE_IPV4_PREFIX_LENGTH, "prefix-length")?)
        .map_err(|_| ModelError::Invalid("prefix length"))?;
    let address = match got.remove(&sid::SOURCE_IPV4_ADDRESS) {
        Some(Member::Text(text)) => match parse_ip(&text)? {
            IpAddr::V4(address) => address,
            IpAddr::V6(_) => return Err(ModelError::Invalid("IPv4 address")),
        },
        Some(_) => return Err(ModelError::Invalid("address")),
        None => return Err(ModelError::Missing("address")),
    };
    Ok(Value::SourceIpv4 {
        address,
        prefix_len,
        lifetime,
    })
}

fn port(
    got: &mut std::collections::BTreeMap<u64, Member>,
    sid: u64,
) -> Result<Option<u16>, ModelError> {
    match got.remove(&sid) {
        Some(Member::Uint(n)) => u16::try_from(n)
            .map(Some)
            .map_err(|_| ModelError::Invalid("port")),
        Some(_) => Err(ModelError::Invalid("port")),
        None => Ok(None),
    }
}

/// The checks of a punt class that do not depend on the other classes.
fn validate_punt(class: &PuntClass) -> Result<(), ModelError> {
    if class.rate == 0 || class.burst == 0 {
        return Err(ModelError::Invalid("punt rate or burst"));
    }
    if class.interface.as_deref() == Some("") {
        return Err(ModelError::Invalid("empty name"));
    }
    if let PuntDestination::Control(name) = &class.destination {
        if !is_control_name(name) {
            return Err(ModelError::Invalid("punt control socket name"));
        }
    }
    // A routing protocol goes to its interface's TAP, and only it does.
    let routing = matches!(class.matches, PuntMatch::Kind(kind) if kind.is_routing_protocol());
    if routing != (class.destination == PuntDestination::Tap) {
        return Err(ModelError::Invalid(
            "punt destination (isis and ospf go to the TAP, and only they do)",
        ));
    }
    if routing && class.interface.is_none() {
        return Err(ModelError::Missing("punt interface of a TAP class"));
    }
    match class.matches {
        PuntMatch::Kind(kind) if kind.is_routing_protocol() => {}
        // A frame has no IP packet to give the kernel.
        PuntMatch::Kind(kind) if kind.is_frame() => {
            if class.destination == PuntDestination::Kernel {
                return Err(ModelError::Invalid(
                    "punt destination (a frame to the kernel)",
                ));
            }
        }
        // The kernel's kinds are what is left of the traffic to the router.
        PuntMatch::Kind(_) => {
            if matches!(class.destination, PuntDestination::Control(_)) {
                return Err(ModelError::Invalid("punt destination (a kernel kind)"));
            }
        }
        PuntMatch::Ip { protocol, ports } => {
            if let Some((first, last)) = ports {
                if !matches!(protocol, 6 | 17) || first > last {
                    return Err(ModelError::Invalid("punt ports"));
                }
            }
        }
    }
    Ok(())
}

fn encode_punt(class: &PuntClass, e: &mut Encoder<'_>) {
    let d = |member: u64| member - sid::PUNT;
    let matches = match class.matches {
        PuntMatch::Kind(_) | PuntMatch::Ip { ports: None, .. } => 1,
        PuntMatch::Ip { ports: Some(_), .. } => 3,
    };
    e.map(3 + matches + u64::from(class.interface.is_some()));
    match class.matches {
        PuntMatch::Kind(kind) => {
            e.u64(d(sid::PUNT_KIND)).text(kind.name());
        }
        PuntMatch::Ip { protocol, ports } => {
            e.u64(d(sid::PUNT_PROTOCOL)).u64(u64::from(protocol));
            if let Some((first, last)) = ports {
                e.u64(d(sid::PUNT_FIRST_PORT))
                    .u64(u64::from(first))
                    .u64(d(sid::PUNT_LAST_PORT))
                    .u64(u64::from(last));
            }
        }
    }
    if let Some(interface) = &class.interface {
        e.u64(d(sid::PUNT_INTERFACE)).text(interface);
    }
    match &class.destination {
        PuntDestination::Control(name) => {
            e.u64(d(sid::PUNT_CONTROL)).text(name);
        }
        PuntDestination::Kernel => {
            e.u64(d(sid::PUNT_KERNEL)).bool(true);
        }
        PuntDestination::Tap => {
            e.u64(d(sid::PUNT_TAP)).bool(true);
        }
        PuntDestination::Drop => {
            e.u64(d(sid::PUNT_DROP)).bool(true);
        }
    }
    e.u64(d(sid::PUNT_RATE))
        .u64(u64::from(class.rate))
        .u64(d(sid::PUNT_BURST))
        .u64(u64::from(class.burst));
}

type Members = std::collections::BTreeMap<u64, Member>;

fn decode_punt(got: &mut Members) -> Result<Value, ModelError> {
    let text = |got: &mut Members, member: u64, what: &'static str| match got.remove(&member) {
        Some(Member::Text(t)) => Ok(Some(t)),
        Some(_) => Err(ModelError::Invalid(what)),
        None => Ok(None),
    };
    let kind = match text(got, sid::PUNT_KIND, "punt kind")? {
        Some(name) => Some(PuntKind::from_name(&name).ok_or(ModelError::Invalid("punt kind"))?),
        None => None,
    };
    let protocol = match got.remove(&sid::PUNT_PROTOCOL) {
        Some(Member::Uint(n)) => {
            Some(u8::try_from(n).map_err(|_| ModelError::Invalid("punt protocol"))?)
        }
        Some(_) => return Err(ModelError::Invalid("punt protocol")),
        None => None,
    };
    let ports = match (
        port(got, sid::PUNT_FIRST_PORT)?,
        port(got, sid::PUNT_LAST_PORT)?,
    ) {
        (Some(first), Some(last)) => Some((first, last)),
        (None, None) => None,
        _ => return Err(ModelError::Missing("first-port and last-port together")),
    };
    let matches = match (kind, protocol) {
        (Some(kind), None) if ports.is_none() => PuntMatch::Kind(kind),
        (None, Some(protocol)) => PuntMatch::Ip { protocol, ports },
        _ => return Err(ModelError::Invalid("punt match (a kind or a protocol)")),
    };
    let interface = text(got, sid::PUNT_INTERFACE, "punt interface")?;
    let control = text(got, sid::PUNT_CONTROL, "punt control")?;
    let flag = |got: &mut Members, member: u64| match got.remove(&member) {
        Some(Member::Bool(true)) => Ok(true),
        Some(_) => Err(ModelError::Invalid("punt destination flag")),
        None => Ok(false),
    };
    let kernel = flag(got, sid::PUNT_KERNEL)?;
    let drop = flag(got, sid::PUNT_DROP)?;
    let tap = flag(got, sid::PUNT_TAP)?;
    let destination = match (control, kernel, drop, tap) {
        (Some(name), false, false, false) => PuntDestination::Control(name),
        (None, true, false, false) => PuntDestination::Kernel,
        (None, false, true, false) => PuntDestination::Drop,
        (None, false, false, true) => PuntDestination::Tap,
        _ => return Err(ModelError::Invalid("punt destination (exactly one)")),
    };
    let number = |got: &mut Members, member: u64, what: &'static str| match got.remove(&member) {
        Some(Member::Uint(n)) => u32::try_from(n).map_err(|_| ModelError::Invalid(what)),
        Some(_) => Err(ModelError::Invalid(what)),
        None => Err(ModelError::Missing(what)),
    };
    Ok(Value::Punt(PuntClass {
        matches,
        interface,
        destination,
        rate: number(got, sid::PUNT_RATE, "rate")?,
        burst: number(got, sid::PUNT_BURST, "burst")?,
    }))
}

#[cfg(test)]
mod ip_text_tests {
    use super::*;

    /// Addresses and prefixes as the standard library writes them, which is
    /// what the tables' text was before.
    #[test]
    fn the_text_of_an_address_or_prefix_is_the_standard_one() {
        let mut seed = 0x6970_7465_7874_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut addresses: Vec<IpAddr> = [
            "0.0.0.0",
            "255.255.255.255",
            "10.0.0.1",
            "100.64.9.99",
            "::",
            "::1",
            "::ffff:192.0.2.1",
            "2001:db8::",
            "fe80::1:0:0:1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ]
        .iter()
        .map(|text| text.parse().unwrap())
        .collect();
        for _ in 0..10_000 {
            let bits = next();
            addresses.push(IpAddr::V4((bits as u32).into()));
            // Zero groups, in runs or not, at random places.
            let mask = (u128::from(next()) << 64 | u128::from(next()))
                & (u128::from(next()) << 64 | u128::from(next()));
            let wide = (u128::from(bits) << 64 | u128::from(next())) & mask;
            addresses.push(IpAddr::V6(wide.into()));
            // An IPv4-mapped address.
            let mapped = std::net::Ipv4Addr::from(bits as u32).to_ipv6_mapped();
            addresses.push(IpAddr::V6(mapped));
        }
        for address in addresses {
            assert_eq!(IpText::of(address).as_str(), address.to_string());
            for len in [0, 7, 24, max_len(&address)] {
                assert_eq!(
                    IpText::prefix(address, len).as_str(),
                    format!("{address}/{len}")
                );
            }
            assert_eq!(parse_ip(&address.to_string()), Ok(address));
        }
    }

    #[test]
    fn an_address_in_another_spelling_is_refused() {
        for text in [
            "010.0.0.1",
            "10.0.0.01",
            "1.2.3",
            "1.2.3.4.5",
            " 1.2.3.4",
            "2001:DB8::1",
            "2001:db8:0:0:0:0:0:1",
            "::ffff:c000:201",
        ] {
            assert!(parse_ip(text).is_err(), "{text}");
        }
    }
}

#[cfg(test)]
mod flavor_tests {
    use super::*;

    #[test]
    fn flavors_are_read_only_as_rfc_8986_names_them() {
        let all = Srv6Flavors {
            psp: true,
            usp: true,
            usd: true,
            next_csid: None,
        };
        assert_eq!(
            Srv6Flavors::parse("End"),
            Some(("End", Srv6Flavors::default()))
        );
        assert_eq!(
            Srv6Flavors::parse("End.X with PSP, USP & USD"),
            Some(("End.X", all))
        );
        let usd = Srv6Flavors {
            usd: true,
            ..Srv6Flavors::default()
        };
        assert_eq!(Srv6Flavors::parse("End with USD"), Some(("End", usd)));
        let (base, csid) = Srv6Flavors::parse("End.X with NEXT-CSID, PSP & USD").unwrap();
        assert_eq!(base, "End.X");
        assert!(csid.next_csid.is_some() && csid.psp && csid.usd && !csid.usp);
        for bad in [
            "End with USD & PSP",
            "End with PSP, USD",
            "End with PSP & PSP",
            "End with XYZ",
            "End with PSP, USP, USD",
            "End with PSP & NEXT-CSID",
            "End with NEXT-CSID & NEXT-CSID",
        ] {
            assert_eq!(Srv6Flavors::parse(bad), None, "{bad}");
        }
    }
}
