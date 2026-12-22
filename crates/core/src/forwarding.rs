//! The IPv4 forwarding path and the batch loop.
//!
//! # Standards
//!
//! Only what this module adds for the router's own packets is listed here; the
//! rest is still described on the items.
//!
//! - RFC 1812 section 5.3.1: the TTL is decremented when a datagram is forwarded.
//!   A datagram from the kernel's interface
//!   ([`ForwardingSnapshot::with_kernel_ingress`]) is the router's own, not
//!   forwarded, so its TTL stays (section 4.2.2.9 lets a router originate any TTL).
//! - RFC 1812 section 5.2.3: an IPv4 datagram for any of the router's addresses is
//!   for the router, whichever interface it came in on. A NAT public address that
//!   came in from another interface than its own is left to NAT (hairpinning).
//! - Discard and reject routes ([`IfId::DISCARD`], [`IfId::REJECT`]): a discard
//!   route drops silently; a reject route is as no route, so the datagram gets
//!   Destination Unreachable (Network) as RFC 1812 section 5.2.7.1 asks.
//! - RFC 1191 and RFC 1812 section 5.2.7: with the firewall, a forwarded ICMPv4
//!   Destination Unreachable, Time Exceeded or Parameter Problem passes as RELATED
//!   to the live flow it quotes, whose source must be the error's destination; it
//!   is not judged by the rules and makes no state.
//!
//! Deviations: with NAT on, an IPv4 datagram decided in another VRF that would leave
//! through an interface of the default VRF (NAT's) is dropped as
//! `VRF_LEAK_INTO_SERVICES`, not translated; with only the firewall on, the
//! firewall judges it as one of the default VRF's, except that a leaked ICMP error
//! or fragment is dropped. Rules can name only the default VRF's interfaces, so a
//! rule with no ingress also admits what other VRFs leak. IPv4 options are not forwarded (see `packet`); a later fragment
//! that starts at offset 1 or 2 is dropped for every protocol, not only TCP (RFC
//! 1858); transit fragments go through the fragment association table, whose
//! limits (entries, per source, held per source) drop what goes past them.
//! An ICMP error about the router's own datagram has the datagram's
//! destination as its source, not a router address (RFC 1812 section 4.3.2.4),
//! because every router address is the kernel's own and Linux discards a packet
//! from one of them.

use crate::firewall::{FirewallPacket, FirewallPlan, FirewallPlanError, FirewallRouteMissPacket};
use crate::ipv4_fragment_tracking::{
    parse_fragment, Ipv4FragmentFirstTicket, Ipv4FragmentFollow, Ipv4FragmentInfo,
    Ipv4FragmentTemplate,
};
use crate::ipv4_fragmentation::Ipv4FragmentPlan;
use crate::nat44::{
    Nat44TcpInboundPlan, Nat44TcpOutboundPlan, Nat44TcpPlanError, Nat44UdpInboundPlan,
    Nat44UdpOutboundPlan, Nat44UdpPlanError,
};
use crate::{
    packet, rfc1624_update, validate_arp, validate_ipv4_frame, ArpOpcode, BatchCompletion,
    ConsumeReason, FirewallAction, FirewallAuditBuffer, FirewallConfig, FirewallConnectionClass,
    FirewallDisposition, FirewallFailure, FirewallPolicySource, FirewallProtocol,
    FirewallRelatedIcmpv4Error, FirewallRelatedIcmpv4Flow, FirewallRuntime, FirewallVerdict,
    Icmpv4ErrorAction, Icmpv4ErrorDisposition, Icmpv4ErrorKind, Icmpv4ErrorRuntime,
    Icmpv4TimeExceededDisposition, IfId, Interface, Ipv4FragmentTracker, Ipv4FragmentationRuntime,
    LocalIpv4Binding, MonotonicMillis, Nat44IcmpConfig, Nat44IcmpDisposition, Nat44IcmpRuntime,
    Nat44Icmpv4ErrorPolicy, Nat44TcpConfig, Nat44TcpDisposition, Nat44TcpRuntime, Nat44UdpConfig,
    Nat44UdpDisposition, Nat44UdpRuntime, Neighbor, PacketBatch, Route, SourceValidation,
    SourceValidationBinding, ARP_ETHERTYPE, IPV4_ETHERTYPE,
};
use hairpin::{decide_nat44_tcp_hairpin, decide_nat44_udp_hairpin, Nat44HairpinDestinationRewrite};
use lookup::{linear, ForwardingIndex};
use nat44_icmp_query::{
    apply_nat44_icmp_rewrite, decide_nat44_icmp_inbound, decide_nat44_icmp_outbound,
    is_query_reply, is_query_request, nat44_icmp_drop, observe_nat44_icmp_security_time,
    peek_icmp_type, require_nat44_icmp_runtime, validate_firewall_icmp_query,
    Nat44IcmpRewriteDecision, Nat44IcmpTransition,
};
use nat44_icmpv4_inside::{decide_nat44_icmpv4_inside_error, is_nat44_icmpv4_inside_candidate};
use unsolicited_syn::hold_unsolicited_syn;
pub use unsolicited_syn::{
    dispatch_nat44_tcp_unsolicited_syns, Nat44TcpUnsolicitedSynDispatchError,
    Nat44TcpUnsolicitedSynDispatchReport, Nat44TcpUnsolicitedSynDisposition,
};

mod hairpin;
mod lookup;
#[cfg(test)]
mod lookup_tests;
mod nat44_icmp_query;
mod nat44_icmpv4_inside;
mod plain_ipv4;
pub use plain_ipv4::{forward_batch_stateless, Stateful};
#[cfg(test)]
mod plain_ipv4_tests;
mod unsolicited_syn;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[repr(u16)]
pub enum DropReason {
    EthernetHeaderTruncated = 1,
    UnsupportedEtherType = 2,
    Ipv4HeaderTruncated = 3,
    Ipv4VersionUnsupported = 4,
    Ipv4IhlTooSmall = 5,
    Ipv4HeaderLengthExceedsPacket = 6,
    Ipv4TotalLengthTooSmall = 7,
    Ipv4TotalLengthExceedsPacket = 8,
    Ipv4HeaderChecksumInvalid = 9,
    Ipv4OptionsUnsupported = 10,
    Ipv4TtlExpired = 11,
    RouteMiss = 12,
    NeighborUnresolved = 13,
    InterfaceMiss = 14,
    ArpPacketTruncated = 15,
    ArpHardwareTypeUnsupported = 16,
    ArpProtocolTypeUnsupported = 17,
    ArpHardwareLengthUnsupported = 18,
    ArpProtocolLengthUnsupported = 19,
    ArpReplyUnsupported = 20,
    ArpOpcodeUnsupported = 21,
    ArpTargetNotLocal = 22,
    ArpSenderHardwareZero = 23,
    ArpSenderHardwareBroadcast = 24,
    ArpSenderHardwareMulticast = 25,
    Icmpv4HeaderTruncated = 26,
    Icmpv4EchoHeaderTruncated = 27,
    Icmpv4ChecksumInvalid = 28,
    Icmpv4EchoCodeInvalid = 29,
    Icmpv4FragmentUnsupported = 30,
    Icmpv4SourceNotUnicast = 31,
    Icmpv4EthernetSourceInvalid = 32,
    Icmpv4EthernetDestinationNotLocal = 33,
    Nat44UdpRuntimeUnavailable = 34,
    Nat44UdpConfigMismatch = 35,
    Nat44UdpUnsupportedTransport = 36,
    Nat44UdpHairpinDisabled = 37,
    Nat44UdpNonAtomicIpv4Unsupported = 38,
    Nat44UdpHeaderTruncated = 39,
    Nat44UdpLengthTooSmall = 40,
    Nat44UdpLengthExceedsIpv4Payload = 41,
    Nat44UdpSourcePortZero = 42,
    Nat44UdpSourceForbidden = 43,
    Nat44UdpReverseAuthorityMismatch = 44,
    Nat44UdpMappingMiss = 45,
    Nat44UdpFilterDenied = 46,
    Nat44UdpMappingTableFull = 47,
    Nat44UdpPeerTableFull = 48,
    Nat44UdpPortExhausted = 49,
    Nat44UdpClockRegression = 50,
    Nat44UdpWrongIngress = 51,
    Nat44UdpWrongEgress = 52,
    Nat44ExternalToInternalBypass = 53,
    Nat44TcpRuntimeUnavailable = 54,
    Nat44TcpConfigMismatch = 55,
    Nat44TcpUnsupportedTransport = 56,
    Nat44TcpHairpinDisabled = 57,
    Nat44TcpNonAtomicIpv4Unsupported = 58,
    Nat44TcpHeaderTruncated = 59,
    Nat44TcpDataOffsetTooSmall = 60,
    Nat44TcpDataOffsetExceedsIpv4Payload = 61,
    Nat44TcpChecksumInvalid = 62,
    Nat44TcpSourcePortZero = 63,
    Nat44TcpSourceForbidden = 64,
    Nat44TcpReverseAuthorityMismatch = 65,
    Nat44TcpMappingMiss = 66,
    Nat44TcpSessionMiss = 67,
    Nat44TcpInvalidInitialFlags = 68,
    Nat44TcpMappingTableFull = 69,
    Nat44TcpSessionTableFull = 70,
    Nat44TcpPortExhausted = 71,
    Nat44TcpClockRegression = 72,
    Nat44TcpWrongIngress = 73,
    Nat44TcpWrongEgress = 74,
    Nat44CombinedRealmMismatch = 75,
    Nat44Icmpv4WrongIngress = 76,
    Nat44Icmpv4OuterOptionsUnsupported = 77,
    Nat44Icmpv4OuterFragmentUnsupported = 78,
    Nat44Icmpv4OuterTtlExpired = 79,
    Nat44Icmpv4HeaderTruncated = 80,
    Nat44Icmpv4ChecksumInvalid = 81,
    Nat44Icmpv4QuoteTruncated = 82,
    Nat44Icmpv4QuotedVersionUnsupported = 83,
    Nat44Icmpv4QuotedIhlTooSmall = 84,
    Nat44Icmpv4QuotedHeaderTruncated = 85,
    Nat44Icmpv4QuotedTotalLengthTooSmall = 86,
    Nat44Icmpv4QuotedChecksumInvalid = 87,
    Nat44Icmpv4QuotedFragmentUnsupported = 88,
    Nat44Icmpv4QuotedProtocolUnsupported = 89,
    Nat44Icmpv4QuotedPublicSourceMismatch = 90,
    Nat44Icmpv4TcpChecksumPartial = 91,
    Nat44Icmpv4WrongEgress = 92,
    Nat44Icmpv4SourceForbidden = 93,
    FirewallRuntimeUnavailable = 94,
    FirewallConfigMismatch = 95,
    FirewallUnsupportedProtocol = 96,
    FirewallIpv4OptionsUnsupported = 97,
    FirewallFragmentUnsupported = 98,
    FirewallTcpHeaderTruncated = 99,
    FirewallTcpDataOffsetTooSmall = 100,
    FirewallTcpDataOffsetExceedsIpv4Payload = 101,
    FirewallTcpChecksumInvalid = 102,
    FirewallTcpPortZero = 103,
    FirewallUdpHeaderTruncated = 104,
    FirewallUdpLengthTooSmall = 105,
    FirewallUdpLengthExceedsIpv4Payload = 106,
    FirewallUdpChecksumInvalid = 107,
    FirewallUdpDestinationPortZero = 108,
    FirewallRuleDenied = 109,
    FirewallDefaultDenied = 110,
    FirewallTcpInvalidInitialFlags = 111,
    FirewallStateTableFull = 112,
    FirewallClockRegression = 113,
    FirewallRelatedIcmpv4Unsupported = 114,
    FirewallRouteUnavailable = 115,
    FirewallRelatedIcmpv4StateMiss = 116,
    Ipv4IngressInterfaceUnknown = 117,
    Ipv4EthernetSourceZero = 118,
    Ipv4EthernetSourceBroadcast = 119,
    Ipv4EthernetSourceMulticast = 120,
    Ipv4EthernetDestinationZero = 121,
    Ipv4EthernetDestinationBroadcast = 122,
    Ipv4EthernetDestinationMulticast = 123,
    Ipv4SourceUnspecifiedNetwork = 124,
    Ipv4SourceLoopback = 125,
    Ipv4SourceMulticast = 126,
    Ipv4SourceLimitedBroadcast = 127,
    Ipv4SourceClassE = 128,
    Ipv4SourceNetworkAddress = 129,
    Ipv4SourceDirectedBroadcast = 130,
    Ipv4DestinationUnspecifiedNetwork = 131,
    Ipv4DestinationLoopback = 132,
    Ipv4DestinationMulticast = 133,
    Ipv4DestinationLimitedBroadcast = 134,
    Ipv4DestinationClassE = 135,
    Ipv4DestinationNetworkAddress = 136,
    Ipv4DestinationDirectedBroadcast = 137,
    EthernetDestinationNotLocal = 138,
    ArpIngressInterfaceUnknown = 139,
    ArpEthernetSourceZero = 140,
    ArpEthernetSourceBroadcast = 141,
    ArpEthernetSourceMulticast = 142,
    ArpEthernetDestinationZero = 143,
    ArpEthernetDestinationMulticast = 144,
    Ipv4SourceLocalAddress = 145,
    Icmpv4EchoDisabled = 146,
    Nat44UdpHairpinFiltered = 147,
    Nat44TcpHairpinFiltered = 148,
    Nat44Icmpv4QuotedRemoteLocal = 149,
    Nat44TcpInboundRemoteQuotaExceeded = 150,
    /// An inside-originated ICMPv4 error is not addressed to the source of
    /// the packet it quotes (RFC 5508 REQ-5).
    Nat44Icmpv4OuterDestinationMismatch = 151,
    /// An inside-originated ICMPv4 error comes from neither the quoted
    /// internal destination nor the router's inside next hop toward it.
    Nat44Icmpv4InsideSourceMismatch = 152,
    /// An external Protocol or Port Unreachable (Type 3, Code 2 or 3) does
    /// not come from the quoted destination host, the only node that
    /// generates it.
    Nat44Icmpv4EndHostSourceMismatch = 153,
    /// An ARP packet's sender protocol address is not on the link of the
    /// ingress interface: outside every direct route out of it and not one
    /// of its configured gateways (ARP-031). Only with the opt-in
    /// [`ArpPolicy::with_require_on_link_sender`]; the RFC 826 default
    /// learns and answers such a sender. Nothing is learned or answered.
    ArpSenderNotOnLink = 154,
    /// A new UDP mapping's internal address already holds the per-host
    /// limit of live mappings (N3, NAT44-092). Nothing was created or
    /// evicted.
    Nat44UdpHostQuotaExceeded = 155,
    /// A new TCP mapping's internal address already holds the per-host
    /// limit of live mappings (N3, NAT44-092). Nothing was created or
    /// evicted.
    Nat44TcpHostQuotaExceeded = 156,
    /// An external ICMPv4 error that NAT44 would translate toward an inside
    /// host exceeds that host's translated-error rate limit (RFC 5508
    /// REQ-10 f, RFC 1812 §4.3.2.8; NAT44-065).
    Nat44Icmpv4TranslatedRateLimited = 157,
    /// A Fragmentation Needed (Type 3, Code 4) error advertises a Next-Hop
    /// MTU of 1 to 67, below the IPv4 minimum of 68 (RFC 791, RFC 1191 §3).
    /// Zero (a router predating RFC 1191) stays valid.
    Nat44Icmpv4FragNeededMtuInvalid = 158,
    /// ICMP query NAT is configured but the tick has no ICMP query runtime.
    Nat44IcmpRuntimeUnavailable = 159,
    /// The ICMP query NAT config or runtime does not match the snapshot, or the runtime's state
    /// failed a commit check.
    Nat44IcmpConfigMismatch = 160,
    /// An ICMPv4 message crossing the NAT from the inside is neither an Echo or Timestamp
    /// request (translated, RFC 5508 REQ-10) nor a translated error, or an inbound message to
    /// the public address is a query reply from the wrong realm. Information and Address Mask
    /// messages (RFC 6918) and inside-originated replies are never translated.
    Nat44IcmpTypeUnsupported = 161,
    /// An ICMP query to translate is a fragment (MF set or a nonzero offset). Unfragmented
    /// queries are translated with DF set or clear (NAT44-116).
    Nat44IcmpFragmentUnsupported = 162,
    /// An ICMP query to translate is shorter than its 8-byte header (20 bytes for Timestamp).
    Nat44IcmpHeaderTruncated = 163,
    /// An ICMP query to translate has a nonzero code (RFC 792).
    Nat44IcmpCodeInvalid = 164,
    /// An ICMP query to translate fails the ICMP checksum.
    Nat44IcmpChecksumInvalid = 165,
    /// An ICMP query's source is not an admissible host (a router or the public address, or not
    /// host-unicast).
    Nat44IcmpSourceForbidden = 166,
    /// An outbound ICMP query's source is not routed back through the inside interface, or an
    /// inbound reply's internal destination has no route.
    Nat44IcmpReverseAuthorityMismatch = 167,
    /// An inbound ICMP query reply names no live query mapping.
    Nat44IcmpMappingMiss = 168,
    /// An inbound ICMP query reply comes from a remote address the mapping has not queried
    /// (address-dependent filtering).
    Nat44IcmpFilterDenied = 169,
    /// A new ICMP query mapping found no free or expired slot. Nothing was evicted.
    Nat44IcmpMappingTableFull = 170,
    /// A new ICMP query filter peer found no free or reusable slot. Nothing was evicted.
    Nat44IcmpPeerTableFull = 171,
    /// Every public ICMP query identifier has a live owner.
    Nat44IcmpIdentifierExhausted = 172,
    /// A new ICMP query mapping's internal address already holds the per-host limit of live
    /// query mappings (N3 applied to queries). Nothing was created or evicted.
    Nat44IcmpHostQuotaExceeded = 173,
    /// The ICMP query NAT runtime observed time going backwards.
    Nat44IcmpClockRegression = 174,
    /// A query reply addressed to the public address arrived on another interface than the
    /// outside (no inbound query session exists to reach from the inside).
    Nat44IcmpWrongIngress = 175,
    /// An inbound query reply's internal destination is not routed through the inside
    /// interface.
    Nat44IcmpWrongEgress = 176,
    /// An ICMP Echo or Timestamp message evaluated by the firewall is truncated, has a nonzero
    /// code, or fails the ICMP checksum.
    FirewallIcmpQueryInvalid = 177,
    /// An ICMP Echo/Timestamp reply without a firewall flow matched an
    /// allow-stateful rule: only a request opens an ICMP flow (N5).
    FirewallIcmpReplyWithoutRequest = 178,
    /// A new UDP filter peer (or the new mapping that would carry it) for an internal address
    /// that already holds the per-host limit of peers on live mappings (N6, RFC 6888 REQ-5).
    /// Nothing was created or evicted.
    Nat44UdpHostPeerQuotaExceeded = 179,
    /// A new host-initiated TCP session (or the new mapping that would carry it) for an
    /// internal address that already holds the per-host limit of sessions it keeps alive (N6,
    /// RFC 6888 REQ-5). Nothing was created or evicted.
    Nat44TcpHostSessionQuotaExceeded = 180,
    /// A new ICMP query filter peer (or the new query mapping that would carry it) for an
    /// internal address that already holds the per-host limit of peers on live query mappings
    /// (N6). Nothing was created or evicted.
    Nat44IcmpHostPeerQuotaExceeded = 181,
    /// A forwarded IPv4 datagram with Don't Fragment set is longer than the
    /// MTU of its egress interface (RFC 1812 §§4.2.2.7, 5.2.7.1). It is
    /// discarded and, unless suppressed, ICMP Destination Unreachable,
    /// Fragmentation Needed and DF Set (Type 3, Code 4) carrying the egress
    /// MTU as Next-Hop MTU (RFC 1191 §4) is queued to its source (MTU1).
    Ipv4FragmentationNeeded = 182,
    /// A forwarded IPv4 datagram without Don't Fragment is longer than the
    /// MTU of its egress interface and fragmentation is off
    /// (`[fragmentation] enabled = false`, a hardening option against RFC
    /// 1812 §4.2.2.7) or not part of the composition. It is discarded
    /// without an ICMP error (Code 4 means DF set). With fragmentation on
    /// (the default, MTU2 part B) such a datagram is fragmented instead.
    Ipv4FragmentationRequired = 183,
    /// The local Echo Reply to a valid Echo Request would be longer than the
    /// MTU of its egress interface (the request arrived over a device MTU
    /// above the configured interface MTU). It is not sent; the router does
    /// not fragment its own datagrams.
    Icmpv4EchoReplyExceedsMtu = 184,
    /// A datagram within the egress MTU arrived in a frame whose Ethernet
    /// payload (the datagram plus bytes after its Total Length) is longer
    /// than that MTU. The backend sends the whole frame, so it would exceed
    /// the link MTU; it is discarded without an ICMP error (the datagram
    /// itself fits). Minimum Ethernet padding (to 60 bytes) never trips it,
    /// since every MTU is at least 68 (MTU1 review).
    Ipv4FrameExceedsMtu = 185,
    /// A DF-clear datagram above the egress MTU would need more fragments
    /// than `[fragmentation] max-fragments-per-datagram`. The whole
    /// datagram is discarded before any NAT, firewall, or ID state commits;
    /// no fragment is sent (MTU2 part B).
    Ipv4FragmentationTooManyFragments = 186,
    /// A DF-clear datagram above the egress MTU found every fragmentation
    /// slot of this tick taken (`[fragmentation] datagrams`). The whole
    /// datagram is discarded before any state commits (MTU2 part B).
    Ipv4FragmentationQueueFull = 187,
    /// A DF-clear datagram above the egress MTU is longer than a
    /// fragmentation slot. The config sizes slots for the largest of the
    /// interface MTUs, the longest AF_XDP datagram (3826 bytes), and the
    /// AF_PACKET `max-frame-len` minus 14, so no production port delivers a
    /// longer one; only a simulated frame can be. The whole
    /// datagram is discarded before any state commits (MTU2 part B).
    Ipv4FragmentationDatagramTooLarge = 188,
    /// A DF-clear fragment above the egress MTU whose data, at its Fragment
    /// Offset, ends past the largest IPv4 datagram (RFC 791: 65535 bytes,
    /// so `offset * 8 + data > 65515`): malformed, not cut further. The
    /// whole fragment is discarded before any state commits (MTU2 part B).
    /// Not reached in production: the fragment association table (NAT-FRAG)
    /// refuses such a fragment first (`IPV4_FRAGMENT_MALFORMED`), and without
    /// the table the firewall refuses every received fragment.
    Ipv4FragmentationOffsetOverflow = 189,
    /// A later fragment (Fragment Offset not 0) of a datagram whose first
    /// fragment the router refused (firewall, NAT, or any forwarding drop):
    /// the fragment association entry refuses the rest of the datagram
    /// (NAT-FRAG).
    Ipv4FragmentFirstDenied = 190,
    /// A first fragment (MF set, offset 0) for a datagram whose first
    /// fragment was already decided. A byte-identical duplicate (same length
    /// and fingerprint of all its data) is dropped alone; any other one means two
    /// datagrams share the key (an ID reused, or two datagrams that differ
    /// only in what the key leaves out, such as the destination port) or a
    /// different transport header (RFC 1858 §4), and poisons the entry: every
    /// remaining fragment of both is refused (NAT-FRAG).
    Ipv4FragmentDuplicateFirst = 191,
    /// A later fragment that starts inside its first fragment's transport
    /// header (or, before the first fragment is seen, inside the smallest
    /// header of its protocol: 20 bytes for TCP, RFC 1858 §3.2's offset 1
    /// rule) could rewrite the ports or TCP flags the decision was made on
    /// (RFC 1858, RFC 3128). Refused (NAT-FRAG).
    Ipv4FragmentTransportHeaderOverlap = 192,
    /// A fragment that breaks RFC 791's structure: no data, a fragment
    /// with MF set whose data is not a multiple of 8 bytes, data ending
    /// past the largest datagram (65515 data bytes), or a contradiction of
    /// its datagram's end as fixed by the first fragment with MF clear (a
    /// second, different end, or data past it), which also poisons the
    /// association. Refused (NAT-FRAG).
    Ipv4FragmentMalformed = 193,
    /// No free fragment association entry (`[fragment-tracking] entries`)
    /// for a new datagram, after expiring the oldest and with no pending or
    /// refusing entry left to evict (every entry allows a datagram). A first
    /// fragment is refused before its decision, so no NAT or firewall state
    /// commits (NAT-FRAG).
    Ipv4FragmentTableFull = 194,
    /// The datagram's (ingress, source) already has `[fragment-tracking]
    /// entries-per-host` association entries, all allowing (a pending or
    /// refusing one would have been evicted) (NAT-FRAG).
    Ipv4FragmentHostLimit = 195,
    /// A later fragment arrived before its first fragment and no held slot
    /// is free (`[fragment-tracking] held-fragments`, none without
    /// fragmentation), after expiring the oldest entry (NAT-FRAG).
    Ipv4FragmentHoldFull = 196,
    /// A later fragment arrived before its first fragment and its source
    /// already has `[fragment-tracking] held-per-host` held fragments
    /// (NAT-FRAG).
    Ipv4FragmentHostHoldLimit = 197,
    /// A later fragment arrived before its first fragment and is longer
    /// than a held slot (sized like a fragmentation slot, so only a
    /// simulated frame can be) (NAT-FRAG).
    Ipv4FragmentHoldTooLarge = 198,
    /// The datagram's ingress interface already has its share of the
    /// association table (`[fragment-tracking] ingress-share-percent`), none
    /// of it evictable (only allowing entries of datagrams that are still
    /// arriving), so a flood on one interface cannot take the entries of
    /// another's datagrams (NAT-FRAG).
    Ipv4FragmentIngressLimit = 199,
    /// A later fragment arrived before its first fragment and its datagram
    /// already holds the most fragments one datagram may hold (16)
    /// (NAT-FRAG).
    Ipv4FragmentDatagramHoldLimit = 200,
    /// A datagram whose next hop is being resolved could not be held for
    /// replay: every `[resolution.hold] packets` slot is taken by datagrams
    /// waiting for other next hops (ARP-HOLD, RFC 1122 §2.3.2.2). Nothing
    /// committed for it.
    /// No longer produced: ARP-HOLD left core with ARP resolution (the FE
    /// drops a datagram whose neighbor is unknown). The code stays reserved.
    ArpHoldFull = 201,
    /// A datagram whose next hop is being resolved could not be held: its
    /// (ingress, source) already has `[resolution.hold] per-host` datagrams
    /// held (ARP-HOLD).
    /// No longer produced: ARP-HOLD left core with ARP resolution (the FE
    /// drops a datagram whose neighbor is unknown). The code stays reserved.
    ArpHoldHostLimit = 202,
    /// A datagram whose next hop is being resolved is longer than a hold
    /// slot (sized like a fragmentation slot, so only a simulated frame can
    /// be) (ARP-HOLD).
    /// No longer produced: ARP-HOLD left core with ARP resolution (the FE
    /// drops a datagram whose neighbor is unknown). The code stays reserved.
    ArpHoldTooLarge = 203,
    /// A datagram whose next hop is being resolved could not be held: its
    /// ingress interface already has `[resolution.hold] per-ingress`
    /// datagrams held, so a flood arriving on one interface (with any
    /// sources) cannot take the slots of another's hosts (ARP-HOLD).
    /// No longer produced: ARP-HOLD left core with ARP resolution (the FE
    /// drops a datagram whose neighbor is unknown). The code stays reserved.
    ArpHoldIngressLimit = 204,
    /// A whole datagram addressed to the router carries an IP protocol the
    /// router does not implement (not ICMP, TCP, or UDP); a Protocol
    /// Unreachable error (Type 3, Code 2) is generated when enabled
    /// (ICMP-ERR, RFC 1812 §5.2.7.1, RFC 1122 §3.2.2.1).
    Ipv4LocalProtocolUnreachable = 205,
    /// A valid whole UDP datagram addressed to the router: no UDP port is
    /// open on the router, so a Port Unreachable error (Type 3, Code 3) is
    /// generated when enabled (ICMP-ERR, RFC 1122 §4.1.3.1).
    Ipv4LocalUdpPortUnreachable = 206,
    /// A whole UDP datagram addressed to the router with a truncated header,
    /// an invalid UDP length, or a nonzero invalid checksum: silently
    /// discarded without an error (RFC 1122 §4.1.3.4).
    Ipv4LocalUdpInvalid = 207,
    /// A TCP segment addressed to the router, which runs no TCP service.
    /// Silently discarded: a closed TCP port answers with a RST (RFC 793
    /// §3.4 Reset Generation, RFC 1122 §4.2.2.12), not ICMP, and the
    /// router originates no TCP (ICMP-ERR).
    Ipv4LocalTcpUnsupported = 208,
    /// The ingress interface validates IPv4 source addresses (URPF) and the
    /// source failed its mode: strict, the longest matching route for the
    /// source does not leave through the ingress interface (RFC 1812
    /// §5.3.8, RFC 3704 §2.2); loose, the source has no route, or only a
    /// default route unless defaults are allowed (RFC 3704 §§2.4, 2.5).
    /// Silently discarded: no ICMP error (RFC 1812 §5.3.8 "MUST silently
    /// discard"), for transit and router-addressed datagrams alike.
    Ipv4SourceValidationFailed = 209,
    /// A datagram addressed to the router matched a `deny` rule of the
    /// input firewall (`[firewall.input]`, INPUT-FW). Silently discarded
    /// before any local decision: no Echo Reply and no ICMP error of any
    /// kind, whatever the `[icmpv4-errors.generate]` switches and
    /// `[ipv4-origin] echo-reply` say.
    Ipv4InputFirewallRuleDenied = 210,
    /// A datagram addressed to the router matched no input rule and the
    /// input firewall's `default-action` is `deny` (INPUT-FW). Silently
    /// discarded like [`DropReason::Ipv4InputFirewallRuleDenied`].
    Ipv4InputFirewallDefaultDenied = 211,
    /// Shorter than an IPv6 header.
    Ipv6HeaderTruncated = 212,
    /// An IPv6 Ethernet type with a version other than 6.
    Ipv6VersionUnsupported = 213,
    /// The Payload Length runs past the frame.
    Ipv6PayloadLengthExceedsPacket = 214,
    /// Received on an interface the tables do not have.
    Ipv6IngressInterfaceUnknown = 215,
    /// A multicast or zero Ethernet source, or a unicast destination that is not the interface's.
    Ipv6EthernetAddressInvalid = 216,
    /// A multicast source (RFC 4291 section 2.7), or a link-local, unspecified or loopback source of a packet to forward.
    Ipv6SourceInvalid = 217,
    /// A link-local, unspecified or loopback destination, or multicast other than Neighbor Discovery (RFC 4291 section 2.5.6).
    Ipv6DestinationNotForwarded = 218,
    /// The Hop Limit would reach 0 (RFC 8200 section 3). No Time Exceeded yet.
    Ipv6HopLimitExpired = 219,
    /// Longer than the egress MTU. No Packet Too Big yet.
    Ipv6PacketTooBig = 220,
    /// Addressed to the router and not Neighbor Discovery: not handled yet.
    Ipv6LocalUnsupported = 221,
    /// Neighbor Discovery for the control side with no room in the control queue, or no queue.
    Ipv6ControlQueueFull = 222,
    /// A tagged frame whose VLAN ID is no sub-interface of its port.
    VlanUnknown = 223,
    /// The backend cannot take a tag off or put one on.
    VlanNoRoom = 224,
    /// An IPv4 datagram decided in another VRF and leaving through an interface of
    /// the default VRF while it has NAT (or its firewall cannot judge the datagram):
    /// dropped rather than let past them. IPv6 is judged by the firewall instead.
    VrfLeakIntoServices = 225,
    /// IPv6 that would be forwarded within or into a VRF whose IPv6 forwarding is
    /// blocked ([`ForwardingSnapshot::with_ipv6_forwarding_blocked`]).
    Ipv6ForwardingBlocked = 226,
    /// A tunnel's IPv6 packet whose payload is not an IPv4 packet.
    TunnelInnerInvalid = 227,
    /// The backend cannot add or remove the tunnel's IPv6 header in place.
    TunnelNoRoom = 228,
    /// No IPv6 route to the tunnel's remote end.
    TunnelNoRoute = 229,
    /// The wrapped packet is longer than the underlying interface's MTU.
    TunnelMtuExceeded = 230,
    /// A tunnel's IPv6 packet that did not arrive on the interface the default VRF
    /// routes the tunnel's remote end through.
    TunnelWrongIngress = 231,
    /// A PPPoE session frame that is too short or not version 1, type 1, code 0.
    PppoeMalformed = 232,
    /// A PPPoE session frame of no known session (ID, parent and peer).
    PppoeUnknownSession = 233,
    /// A PPPoE session frame that is not IPv4 or IPv6 (LCP, IPCP, ...): not handled.
    PppoeNotIp = 234,
    /// The backend cannot add or remove the PPPoE header in place.
    PppoeNoRoom = 235,
    // 236 to 250 were WireGuard's, which is no longer part of ruster. The codes
    // stay taken, so that no code changes meaning; nothing gives these reasons.
    /// A WireGuard packet whose outer headers are malformed, with options, or a
    /// fragment.
    WireguardOuterInvalid = 236,
    /// A WireGuard data message of no session of the interface.
    WireguardUnknownSession = 237,
    /// A WireGuard data message from an address or port that is not its peer's.
    WireguardWrongEndpoint = 238,
    /// A WireGuard data message that is invalid or whose tag is wrong.
    WireguardAuthentication = 239,
    /// A WireGuard data message with a repeated or too old counter.
    WireguardReplay = 240,
    /// A WireGuard data message whose decrypted packet is not a whole IPv4 packet.
    WireguardInnerInvalid = 241,
    /// A WireGuard data message whose inner source is outside its peer's allowed
    /// addresses.
    WireguardNotAllowed = 242,
    /// The backend cannot take the WireGuard headers off in place.
    WireguardNoRoom = 243,
    /// An authenticated WireGuard keepalive: the peer is alive, nothing to forward.
    WireguardKeepalive = 244,
    /// No WireGuard peer's allowed addresses hold the packet's destination.
    WireguardNoPeer = 245,
    /// The peer has no session (or its counter is used up): the key exchange is
    /// due.
    WireguardNoSession = 246,
    /// No IPv4 route to the peer's endpoint.
    WireguardNoRoute = 247,
    /// The send runtime's staging area is full.
    WireguardQueueFull = 248,
    /// The endpoint is reached through a VLAN sub-interface or a PPPoE session.
    WireguardUnderlyingUnsupported = 249,
    /// The sealed outer packet is longer than the underlying interface's MTU.
    WireguardMtuExceeded = 250,
    /// An ICMPv6 error, while the forward firewall is on, whose quoted packet is no
    /// flow the firewall lets through (or cannot be read).
    FirewallIcmpv6Unrelated = 251,
    /// The route holding the destination is a discard route.
    RouteDiscard = 252,
    /// A translated non-atomic datagram over the rate at which its tuple's IPv4
    /// IDs stay unique within the maximum datagram lifetime (when the NAT limits
    /// it).
    Nat44Ipv4IdRateExceeded = 253,
    /// A frame a bridge does not relay: to a reserved address, from a group or
    /// all-zero source, to the member it came in on, or one the backend has no room
    /// to tag or untag (`crate::MacTable::receive`).
    BridgeDropped = 254,
    /// A bridge member's outer packet (EtherIP) that is cut short, a fragment, has
    /// a bad IPv4 checksum or a wrong EtherIP version (`crate::overlay`).
    OverlayInvalid = 255,
    /// An outer packet for an overlay's address from no remote end it has, or
    /// arriving on an interface outside the default VRF or not to its MAC address.
    OverlayUnknownPeer = 256,
    /// A frame bridged to an overlay that does not fit the underlying interface's
    /// MTU once wrapped (the outer packet is never fragmented).
    OverlayMtuExceeded = 257,
    /// No route in the default VRF to an overlay's remote end.
    OverlayNoRoute = 258,
    /// An overlay's outer packet would leave through a tunnel, PPPoE session, bridge
    /// or overlay, which is not done.
    OverlayUnderlayUnsupported = 259,
    /// The backend has no room to put on or take off an overlay's outer headers.
    OverlayNoRoom = 260,
    /// A packet to a local SRv6 SID whose extension headers are cut short, too
    /// many, a fragment, or whose inner packet is not of the SID's family
    /// (`crate::srv6`).
    Srv6HeaderInvalid = 261,
    /// A packet to a local SRv6 SID dropped with an ICMPv6 Parameter Problem.
    Srv6ParameterProblem = 262,
    /// The backend has no room to take off or put on the SRv6 outer headers.
    Srv6NoRoom = 263,
    /// A packet to an SRv6 End.DT4 or End.DT6 SID whose VRF is not in the tables.
    Srv6VrfUnknown = 264,
    /// A packet unwrapped by End.DT4 or End.DT6 whose inner destination is the
    /// router's: not delivered.
    Srv6ToRouter = 265,
    /// No usable route in the default VRF to an SR policy's first segment.
    Srv6NoRoute = 266,
    /// A packet longer than an SR policy carries once wrapped.
    Srv6MtuExceeded = 267,
    /// A bridged frame longer than the member it goes out of carries.
    BridgeMemberMtuExceeded = 268,
}

use DropReason::*;

impl DropReason {
    /// Every reason in ascending stable code order. Codes are contiguous
    /// from 1, so `ALL[code - 1]` is the reason with that code.
    pub const ALL: [Self; 268] = [
        EthernetHeaderTruncated,
        UnsupportedEtherType,
        Ipv4HeaderTruncated,
        Ipv4VersionUnsupported,
        Ipv4IhlTooSmall,
        Ipv4HeaderLengthExceedsPacket,
        Ipv4TotalLengthTooSmall,
        Ipv4TotalLengthExceedsPacket,
        Ipv4HeaderChecksumInvalid,
        Ipv4OptionsUnsupported,
        Ipv4TtlExpired,
        RouteMiss,
        NeighborUnresolved,
        InterfaceMiss,
        ArpPacketTruncated,
        ArpHardwareTypeUnsupported,
        ArpProtocolTypeUnsupported,
        ArpHardwareLengthUnsupported,
        ArpProtocolLengthUnsupported,
        ArpReplyUnsupported,
        ArpOpcodeUnsupported,
        ArpTargetNotLocal,
        ArpSenderHardwareZero,
        ArpSenderHardwareBroadcast,
        ArpSenderHardwareMulticast,
        Icmpv4HeaderTruncated,
        Icmpv4EchoHeaderTruncated,
        Icmpv4ChecksumInvalid,
        Icmpv4EchoCodeInvalid,
        Icmpv4FragmentUnsupported,
        Icmpv4SourceNotUnicast,
        Icmpv4EthernetSourceInvalid,
        Icmpv4EthernetDestinationNotLocal,
        Nat44UdpRuntimeUnavailable,
        Nat44UdpConfigMismatch,
        Nat44UdpUnsupportedTransport,
        Nat44UdpHairpinDisabled,
        Nat44UdpNonAtomicIpv4Unsupported,
        Nat44UdpHeaderTruncated,
        Nat44UdpLengthTooSmall,
        Nat44UdpLengthExceedsIpv4Payload,
        Nat44UdpSourcePortZero,
        Nat44UdpSourceForbidden,
        Nat44UdpReverseAuthorityMismatch,
        Nat44UdpMappingMiss,
        Nat44UdpFilterDenied,
        Nat44UdpMappingTableFull,
        Nat44UdpPeerTableFull,
        Nat44UdpPortExhausted,
        Nat44UdpClockRegression,
        Nat44UdpWrongIngress,
        Nat44UdpWrongEgress,
        Nat44ExternalToInternalBypass,
        Nat44TcpRuntimeUnavailable,
        Nat44TcpConfigMismatch,
        Nat44TcpUnsupportedTransport,
        Nat44TcpHairpinDisabled,
        Nat44TcpNonAtomicIpv4Unsupported,
        Nat44TcpHeaderTruncated,
        Nat44TcpDataOffsetTooSmall,
        Nat44TcpDataOffsetExceedsIpv4Payload,
        Nat44TcpChecksumInvalid,
        Nat44TcpSourcePortZero,
        Nat44TcpSourceForbidden,
        Nat44TcpReverseAuthorityMismatch,
        Nat44TcpMappingMiss,
        Nat44TcpSessionMiss,
        Nat44TcpInvalidInitialFlags,
        Nat44TcpMappingTableFull,
        Nat44TcpSessionTableFull,
        Nat44TcpPortExhausted,
        Nat44TcpClockRegression,
        Nat44TcpWrongIngress,
        Nat44TcpWrongEgress,
        Nat44CombinedRealmMismatch,
        Nat44Icmpv4WrongIngress,
        Nat44Icmpv4OuterOptionsUnsupported,
        Nat44Icmpv4OuterFragmentUnsupported,
        Nat44Icmpv4OuterTtlExpired,
        Nat44Icmpv4HeaderTruncated,
        Nat44Icmpv4ChecksumInvalid,
        Nat44Icmpv4QuoteTruncated,
        Nat44Icmpv4QuotedVersionUnsupported,
        Nat44Icmpv4QuotedIhlTooSmall,
        Nat44Icmpv4QuotedHeaderTruncated,
        Nat44Icmpv4QuotedTotalLengthTooSmall,
        Nat44Icmpv4QuotedChecksumInvalid,
        Nat44Icmpv4QuotedFragmentUnsupported,
        Nat44Icmpv4QuotedProtocolUnsupported,
        Nat44Icmpv4QuotedPublicSourceMismatch,
        Nat44Icmpv4TcpChecksumPartial,
        Nat44Icmpv4WrongEgress,
        Nat44Icmpv4SourceForbidden,
        FirewallRuntimeUnavailable,
        FirewallConfigMismatch,
        FirewallUnsupportedProtocol,
        FirewallIpv4OptionsUnsupported,
        FirewallFragmentUnsupported,
        FirewallTcpHeaderTruncated,
        FirewallTcpDataOffsetTooSmall,
        FirewallTcpDataOffsetExceedsIpv4Payload,
        FirewallTcpChecksumInvalid,
        FirewallTcpPortZero,
        FirewallUdpHeaderTruncated,
        FirewallUdpLengthTooSmall,
        FirewallUdpLengthExceedsIpv4Payload,
        FirewallUdpChecksumInvalid,
        FirewallUdpDestinationPortZero,
        FirewallRuleDenied,
        FirewallDefaultDenied,
        FirewallTcpInvalidInitialFlags,
        FirewallStateTableFull,
        FirewallClockRegression,
        FirewallRelatedIcmpv4Unsupported,
        FirewallRouteUnavailable,
        FirewallRelatedIcmpv4StateMiss,
        Ipv4IngressInterfaceUnknown,
        Ipv4EthernetSourceZero,
        Ipv4EthernetSourceBroadcast,
        Ipv4EthernetSourceMulticast,
        Ipv4EthernetDestinationZero,
        Ipv4EthernetDestinationBroadcast,
        Ipv4EthernetDestinationMulticast,
        Ipv4SourceUnspecifiedNetwork,
        Ipv4SourceLoopback,
        Ipv4SourceMulticast,
        Ipv4SourceLimitedBroadcast,
        Ipv4SourceClassE,
        Ipv4SourceNetworkAddress,
        Ipv4SourceDirectedBroadcast,
        Ipv4DestinationUnspecifiedNetwork,
        Ipv4DestinationLoopback,
        Ipv4DestinationMulticast,
        Ipv4DestinationLimitedBroadcast,
        Ipv4DestinationClassE,
        Ipv4DestinationNetworkAddress,
        Ipv4DestinationDirectedBroadcast,
        EthernetDestinationNotLocal,
        ArpIngressInterfaceUnknown,
        ArpEthernetSourceZero,
        ArpEthernetSourceBroadcast,
        ArpEthernetSourceMulticast,
        ArpEthernetDestinationZero,
        ArpEthernetDestinationMulticast,
        Ipv4SourceLocalAddress,
        Icmpv4EchoDisabled,
        Nat44UdpHairpinFiltered,
        Nat44TcpHairpinFiltered,
        Nat44Icmpv4QuotedRemoteLocal,
        Nat44TcpInboundRemoteQuotaExceeded,
        Nat44Icmpv4OuterDestinationMismatch,
        Nat44Icmpv4InsideSourceMismatch,
        Nat44Icmpv4EndHostSourceMismatch,
        ArpSenderNotOnLink,
        Nat44UdpHostQuotaExceeded,
        Nat44TcpHostQuotaExceeded,
        Nat44Icmpv4TranslatedRateLimited,
        Nat44Icmpv4FragNeededMtuInvalid,
        Nat44IcmpRuntimeUnavailable,
        Nat44IcmpConfigMismatch,
        Nat44IcmpTypeUnsupported,
        Nat44IcmpFragmentUnsupported,
        Nat44IcmpHeaderTruncated,
        Nat44IcmpCodeInvalid,
        Nat44IcmpChecksumInvalid,
        Nat44IcmpSourceForbidden,
        Nat44IcmpReverseAuthorityMismatch,
        Nat44IcmpMappingMiss,
        Nat44IcmpFilterDenied,
        Nat44IcmpMappingTableFull,
        Nat44IcmpPeerTableFull,
        Nat44IcmpIdentifierExhausted,
        Nat44IcmpHostQuotaExceeded,
        Nat44IcmpClockRegression,
        Nat44IcmpWrongIngress,
        Nat44IcmpWrongEgress,
        FirewallIcmpQueryInvalid,
        FirewallIcmpReplyWithoutRequest,
        Nat44UdpHostPeerQuotaExceeded,
        Nat44TcpHostSessionQuotaExceeded,
        Nat44IcmpHostPeerQuotaExceeded,
        Ipv4FragmentationNeeded,
        Ipv4FragmentationRequired,
        Icmpv4EchoReplyExceedsMtu,
        Ipv4FrameExceedsMtu,
        Ipv4FragmentationTooManyFragments,
        Ipv4FragmentationQueueFull,
        Ipv4FragmentationDatagramTooLarge,
        Ipv4FragmentationOffsetOverflow,
        Ipv4FragmentFirstDenied,
        Ipv4FragmentDuplicateFirst,
        Ipv4FragmentTransportHeaderOverlap,
        Ipv4FragmentMalformed,
        Ipv4FragmentTableFull,
        Ipv4FragmentHostLimit,
        Ipv4FragmentHoldFull,
        Ipv4FragmentHostHoldLimit,
        Ipv4FragmentHoldTooLarge,
        Ipv4FragmentIngressLimit,
        Ipv4FragmentDatagramHoldLimit,
        ArpHoldFull,
        ArpHoldHostLimit,
        ArpHoldTooLarge,
        ArpHoldIngressLimit,
        Ipv4LocalProtocolUnreachable,
        Ipv4LocalUdpPortUnreachable,
        Ipv4LocalUdpInvalid,
        Ipv4LocalTcpUnsupported,
        Ipv4SourceValidationFailed,
        Ipv4InputFirewallRuleDenied,
        Ipv4InputFirewallDefaultDenied,
        Ipv6HeaderTruncated,
        Ipv6VersionUnsupported,
        Ipv6PayloadLengthExceedsPacket,
        Ipv6IngressInterfaceUnknown,
        Ipv6EthernetAddressInvalid,
        Ipv6SourceInvalid,
        Ipv6DestinationNotForwarded,
        Ipv6HopLimitExpired,
        Ipv6PacketTooBig,
        Ipv6LocalUnsupported,
        Ipv6ControlQueueFull,
        VlanUnknown,
        VlanNoRoom,
        VrfLeakIntoServices,
        Ipv6ForwardingBlocked,
        TunnelInnerInvalid,
        TunnelNoRoom,
        TunnelNoRoute,
        TunnelMtuExceeded,
        TunnelWrongIngress,
        PppoeMalformed,
        PppoeUnknownSession,
        PppoeNotIp,
        PppoeNoRoom,
        WireguardOuterInvalid,
        WireguardUnknownSession,
        WireguardWrongEndpoint,
        WireguardAuthentication,
        WireguardReplay,
        WireguardInnerInvalid,
        WireguardNotAllowed,
        WireguardNoRoom,
        WireguardKeepalive,
        WireguardNoPeer,
        WireguardNoSession,
        WireguardNoRoute,
        WireguardQueueFull,
        WireguardUnderlyingUnsupported,
        WireguardMtuExceeded,
        FirewallIcmpv6Unrelated,
        RouteDiscard,
        Nat44Ipv4IdRateExceeded,
        BridgeDropped,
        OverlayInvalid,
        OverlayUnknownPeer,
        OverlayMtuExceeded,
        OverlayNoRoute,
        OverlayUnderlayUnsupported,
        OverlayNoRoom,
        Srv6HeaderInvalid,
        Srv6ParameterProblem,
        Srv6NoRoom,
        Srv6VrfUnknown,
        Srv6ToRouter,
        Srv6NoRoute,
        Srv6MtuExceeded,
        BridgeMemberMtuExceeded,
    ];

    /// Its stable discriminant: from 1 to the length of [`Self::ALL`].
    #[must_use]
    pub const fn number(self) -> u16 {
        self as u16
    }

    /// The reason with stable discriminant `code`, if any.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        let index = code as usize;
        if index == 0 || index > Self::ALL.len() {
            return None;
        }
        Some(Self::ALL[index - 1])
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            EthernetHeaderTruncated => "ETHERNET_HEADER_TRUNCATED",
            UnsupportedEtherType => "UNSUPPORTED_ETHERTYPE",
            Ipv4HeaderTruncated => "IPV4_HEADER_TRUNCATED",
            Ipv4VersionUnsupported => "IPV4_VERSION_UNSUPPORTED",
            Ipv4IhlTooSmall => "IPV4_IHL_TOO_SMALL",
            Ipv4HeaderLengthExceedsPacket => "IPV4_HEADER_LENGTH_EXCEEDS_PACKET",
            Ipv4TotalLengthTooSmall => "IPV4_TOTAL_LENGTH_TOO_SMALL",
            Ipv4TotalLengthExceedsPacket => "IPV4_TOTAL_LENGTH_EXCEEDS_PACKET",
            Ipv4HeaderChecksumInvalid => "IPV4_HEADER_CHECKSUM_INVALID",
            Ipv4OptionsUnsupported => "IPV4_OPTIONS_UNSUPPORTED",
            Ipv4TtlExpired => "IPV4_TTL_EXPIRED",
            RouteMiss => "ROUTE_MISS",
            NeighborUnresolved => "NEIGHBOR_UNRESOLVED",
            InterfaceMiss => "INTERFACE_MISS",
            ArpPacketTruncated => "ARP_PACKET_TRUNCATED",
            ArpHardwareTypeUnsupported => "ARP_HARDWARE_TYPE_UNSUPPORTED",
            ArpProtocolTypeUnsupported => "ARP_PROTOCOL_TYPE_UNSUPPORTED",
            ArpHardwareLengthUnsupported => "ARP_HARDWARE_LENGTH_UNSUPPORTED",
            ArpProtocolLengthUnsupported => "ARP_PROTOCOL_LENGTH_UNSUPPORTED",
            ArpReplyUnsupported => "ARP_REPLY_UNSUPPORTED",
            ArpOpcodeUnsupported => "ARP_OPCODE_UNSUPPORTED",
            ArpTargetNotLocal => "ARP_TARGET_NOT_LOCAL",
            ArpSenderHardwareZero => "ARP_SENDER_HARDWARE_ZERO",
            ArpSenderHardwareBroadcast => "ARP_SENDER_HARDWARE_BROADCAST",
            ArpSenderHardwareMulticast => "ARP_SENDER_HARDWARE_MULTICAST",
            Icmpv4HeaderTruncated => "ICMPV4_HEADER_TRUNCATED",
            Icmpv4EchoHeaderTruncated => "ICMPV4_ECHO_HEADER_TRUNCATED",
            Icmpv4ChecksumInvalid => "ICMPV4_CHECKSUM_INVALID",
            Icmpv4EchoCodeInvalid => "ICMPV4_ECHO_CODE_INVALID",
            Icmpv4FragmentUnsupported => "ICMPV4_FRAGMENT_UNSUPPORTED",
            Icmpv4SourceNotUnicast => "ICMPV4_SOURCE_NOT_UNICAST",
            Icmpv4EthernetSourceInvalid => "ICMPV4_ETHERNET_SOURCE_INVALID",
            Icmpv4EthernetDestinationNotLocal => "ICMPV4_ETHERNET_DESTINATION_NOT_LOCAL",
            Nat44UdpRuntimeUnavailable => "NAT44_UDP_RUNTIME_UNAVAILABLE",
            Nat44UdpConfigMismatch => "NAT44_UDP_CONFIG_MISMATCH",
            Nat44UdpUnsupportedTransport => "NAT44_UDP_UNSUPPORTED_TRANSPORT",
            Nat44UdpHairpinDisabled => "NAT44_UDP_HAIRPIN_DISABLED",
            Nat44UdpNonAtomicIpv4Unsupported => "NAT44_UDP_NON_ATOMIC_IPV4_UNSUPPORTED",
            Nat44UdpHeaderTruncated => "NAT44_UDP_HEADER_TRUNCATED",
            Nat44UdpLengthTooSmall => "NAT44_UDP_LENGTH_TOO_SMALL",
            Nat44UdpLengthExceedsIpv4Payload => "NAT44_UDP_LENGTH_EXCEEDS_IPV4_PAYLOAD",
            Nat44UdpSourcePortZero => "NAT44_UDP_SOURCE_PORT_ZERO",
            Nat44UdpSourceForbidden => "NAT44_UDP_SOURCE_FORBIDDEN",
            Nat44UdpReverseAuthorityMismatch => "NAT44_UDP_REVERSE_AUTHORITY_MISMATCH",
            Nat44UdpMappingMiss => "NAT44_UDP_MAPPING_MISS",
            Nat44UdpFilterDenied => "NAT44_UDP_FILTER_DENIED",
            Nat44UdpMappingTableFull => "NAT44_UDP_MAPPING_TABLE_FULL",
            Nat44UdpPeerTableFull => "NAT44_UDP_PEER_TABLE_FULL",
            Nat44UdpPortExhausted => "NAT44_UDP_PORT_EXHAUSTED",
            Nat44UdpClockRegression => "NAT44_UDP_CLOCK_REGRESSION",
            Nat44UdpWrongIngress => "NAT44_UDP_WRONG_INGRESS",
            Nat44UdpWrongEgress => "NAT44_UDP_WRONG_EGRESS",
            Nat44ExternalToInternalBypass => "NAT44_EXTERNAL_TO_INTERNAL_BYPASS",
            Nat44TcpRuntimeUnavailable => "NAT44_TCP_RUNTIME_UNAVAILABLE",
            Nat44TcpConfigMismatch => "NAT44_TCP_CONFIG_MISMATCH",
            Nat44TcpUnsupportedTransport => "NAT44_TCP_UNSUPPORTED_TRANSPORT",
            Nat44TcpHairpinDisabled => "NAT44_TCP_HAIRPIN_DISABLED",
            Nat44TcpNonAtomicIpv4Unsupported => "NAT44_TCP_NON_ATOMIC_IPV4_UNSUPPORTED",
            Nat44TcpHeaderTruncated => "NAT44_TCP_HEADER_TRUNCATED",
            Nat44TcpDataOffsetTooSmall => "NAT44_TCP_DATA_OFFSET_TOO_SMALL",
            Nat44TcpDataOffsetExceedsIpv4Payload => "NAT44_TCP_DATA_OFFSET_EXCEEDS_IPV4_PAYLOAD",
            Nat44TcpChecksumInvalid => "NAT44_TCP_CHECKSUM_INVALID",
            Nat44TcpSourcePortZero => "NAT44_TCP_SOURCE_PORT_ZERO",
            Nat44TcpSourceForbidden => "NAT44_TCP_SOURCE_FORBIDDEN",
            Nat44TcpReverseAuthorityMismatch => "NAT44_TCP_REVERSE_AUTHORITY_MISMATCH",
            Nat44TcpMappingMiss => "NAT44_TCP_MAPPING_MISS",
            Nat44TcpSessionMiss => "NAT44_TCP_SESSION_MISS",
            Nat44TcpInvalidInitialFlags => "NAT44_TCP_INVALID_INITIAL_FLAGS",
            Nat44TcpMappingTableFull => "NAT44_TCP_MAPPING_TABLE_FULL",
            Nat44TcpSessionTableFull => "NAT44_TCP_SESSION_TABLE_FULL",
            Nat44TcpPortExhausted => "NAT44_TCP_PORT_EXHAUSTED",
            Nat44TcpClockRegression => "NAT44_TCP_CLOCK_REGRESSION",
            Nat44TcpWrongIngress => "NAT44_TCP_WRONG_INGRESS",
            Nat44TcpWrongEgress => "NAT44_TCP_WRONG_EGRESS",
            Nat44CombinedRealmMismatch => "NAT44_COMBINED_REALM_MISMATCH",
            Nat44Icmpv4WrongIngress => "NAT44_ICMPV4_WRONG_INGRESS",
            Nat44Icmpv4OuterOptionsUnsupported => "NAT44_ICMPV4_OUTER_OPTIONS_UNSUPPORTED",
            Nat44Icmpv4OuterFragmentUnsupported => "NAT44_ICMPV4_OUTER_FRAGMENT_UNSUPPORTED",
            Nat44Icmpv4OuterTtlExpired => "NAT44_ICMPV4_OUTER_TTL_EXPIRED",
            Nat44Icmpv4HeaderTruncated => "NAT44_ICMPV4_HEADER_TRUNCATED",
            Nat44Icmpv4ChecksumInvalid => "NAT44_ICMPV4_CHECKSUM_INVALID",
            Nat44Icmpv4QuoteTruncated => "NAT44_ICMPV4_QUOTE_TRUNCATED",
            Nat44Icmpv4QuotedVersionUnsupported => "NAT44_ICMPV4_QUOTED_VERSION_UNSUPPORTED",
            Nat44Icmpv4QuotedIhlTooSmall => "NAT44_ICMPV4_QUOTED_IHL_TOO_SMALL",
            Nat44Icmpv4QuotedHeaderTruncated => "NAT44_ICMPV4_QUOTED_HEADER_TRUNCATED",
            Nat44Icmpv4QuotedTotalLengthTooSmall => "NAT44_ICMPV4_QUOTED_TOTAL_LENGTH_TOO_SMALL",
            Nat44Icmpv4QuotedChecksumInvalid => "NAT44_ICMPV4_QUOTED_CHECKSUM_INVALID",
            Nat44Icmpv4QuotedFragmentUnsupported => "NAT44_ICMPV4_QUOTED_FRAGMENT_UNSUPPORTED",
            Nat44Icmpv4QuotedProtocolUnsupported => "NAT44_ICMPV4_QUOTED_PROTOCOL_UNSUPPORTED",
            Nat44Icmpv4QuotedPublicSourceMismatch => "NAT44_ICMPV4_QUOTED_PUBLIC_SOURCE_MISMATCH",
            Nat44Icmpv4TcpChecksumPartial => "NAT44_ICMPV4_TCP_CHECKSUM_PARTIAL",
            Nat44Icmpv4WrongEgress => "NAT44_ICMPV4_WRONG_EGRESS",
            Nat44Icmpv4SourceForbidden => "NAT44_ICMPV4_SOURCE_FORBIDDEN",
            FirewallRuntimeUnavailable => "FIREWALL_RUNTIME_UNAVAILABLE",
            FirewallConfigMismatch => "FIREWALL_CONFIG_MISMATCH",
            FirewallUnsupportedProtocol => "FIREWALL_UNSUPPORTED_PROTOCOL",
            FirewallIpv4OptionsUnsupported => "FIREWALL_IPV4_OPTIONS_UNSUPPORTED",
            FirewallFragmentUnsupported => "FIREWALL_FRAGMENT_UNSUPPORTED",
            FirewallTcpHeaderTruncated => "FIREWALL_TCP_HEADER_TRUNCATED",
            FirewallTcpDataOffsetTooSmall => "FIREWALL_TCP_DATA_OFFSET_TOO_SMALL",
            FirewallTcpDataOffsetExceedsIpv4Payload => {
                "FIREWALL_TCP_DATA_OFFSET_EXCEEDS_IPV4_PAYLOAD"
            }
            FirewallTcpChecksumInvalid => "FIREWALL_TCP_CHECKSUM_INVALID",
            FirewallTcpPortZero => "FIREWALL_TCP_PORT_ZERO",
            FirewallUdpHeaderTruncated => "FIREWALL_UDP_HEADER_TRUNCATED",
            FirewallUdpLengthTooSmall => "FIREWALL_UDP_LENGTH_TOO_SMALL",
            FirewallUdpLengthExceedsIpv4Payload => "FIREWALL_UDP_LENGTH_EXCEEDS_IPV4_PAYLOAD",
            FirewallUdpChecksumInvalid => "FIREWALL_UDP_CHECKSUM_INVALID",
            FirewallUdpDestinationPortZero => "FIREWALL_UDP_DESTINATION_PORT_ZERO",
            FirewallRuleDenied => "FIREWALL_RULE_DENIED",
            FirewallDefaultDenied => "FIREWALL_DEFAULT_DENIED",
            FirewallTcpInvalidInitialFlags => "FIREWALL_TCP_INVALID_INITIAL_FLAGS",
            FirewallStateTableFull => "FIREWALL_STATE_TABLE_FULL",
            FirewallClockRegression => "FIREWALL_CLOCK_REGRESSION",
            FirewallRelatedIcmpv4Unsupported => "FIREWALL_RELATED_ICMPV4_UNSUPPORTED",
            FirewallRouteUnavailable => "FIREWALL_ROUTE_UNAVAILABLE",
            FirewallRelatedIcmpv4StateMiss => "FIREWALL_RELATED_ICMPV4_STATE_MISS",
            Ipv4IngressInterfaceUnknown => "IPV4_INGRESS_INTERFACE_UNKNOWN",
            Ipv4EthernetSourceZero => "IPV4_ETHERNET_SOURCE_ZERO",
            Ipv4EthernetSourceBroadcast => "IPV4_ETHERNET_SOURCE_BROADCAST",
            Ipv4EthernetSourceMulticast => "IPV4_ETHERNET_SOURCE_MULTICAST",
            Ipv4EthernetDestinationZero => "IPV4_ETHERNET_DESTINATION_ZERO",
            Ipv4EthernetDestinationBroadcast => "IPV4_ETHERNET_DESTINATION_BROADCAST",
            Ipv4EthernetDestinationMulticast => "IPV4_ETHERNET_DESTINATION_MULTICAST",
            Ipv4SourceUnspecifiedNetwork => "IPV4_SOURCE_UNSPECIFIED_NETWORK",
            Ipv4SourceLoopback => "IPV4_SOURCE_LOOPBACK",
            Ipv4SourceMulticast => "IPV4_SOURCE_MULTICAST",
            Ipv4SourceLimitedBroadcast => "IPV4_SOURCE_LIMITED_BROADCAST",
            Ipv4SourceClassE => "IPV4_SOURCE_CLASS_E",
            Ipv4SourceNetworkAddress => "IPV4_SOURCE_NETWORK_ADDRESS",
            Ipv4SourceDirectedBroadcast => "IPV4_SOURCE_DIRECTED_BROADCAST",
            Ipv4DestinationUnspecifiedNetwork => "IPV4_DESTINATION_UNSPECIFIED_NETWORK",
            Ipv4DestinationLoopback => "IPV4_DESTINATION_LOOPBACK",
            Ipv4DestinationMulticast => "IPV4_DESTINATION_MULTICAST",
            Ipv4DestinationLimitedBroadcast => "IPV4_DESTINATION_LIMITED_BROADCAST",
            Ipv4DestinationClassE => "IPV4_DESTINATION_CLASS_E",
            Ipv4DestinationNetworkAddress => "IPV4_DESTINATION_NETWORK_ADDRESS",
            Ipv4DestinationDirectedBroadcast => "IPV4_DESTINATION_DIRECTED_BROADCAST",
            EthernetDestinationNotLocal => "ETHERNET_DESTINATION_NOT_LOCAL",
            ArpIngressInterfaceUnknown => "ARP_INGRESS_INTERFACE_UNKNOWN",
            ArpEthernetSourceZero => "ARP_ETHERNET_SOURCE_ZERO",
            ArpEthernetSourceBroadcast => "ARP_ETHERNET_SOURCE_BROADCAST",
            ArpEthernetSourceMulticast => "ARP_ETHERNET_SOURCE_MULTICAST",
            ArpEthernetDestinationZero => "ARP_ETHERNET_DESTINATION_ZERO",
            ArpEthernetDestinationMulticast => "ARP_ETHERNET_DESTINATION_MULTICAST",
            Ipv4SourceLocalAddress => "IPV4_SOURCE_LOCAL_ADDRESS",
            Icmpv4EchoDisabled => "ICMPV4_ECHO_DISABLED",
            Nat44UdpHairpinFiltered => "NAT44_UDP_HAIRPIN_FILTERED",
            Nat44TcpHairpinFiltered => "NAT44_TCP_HAIRPIN_FILTERED",
            Nat44Icmpv4QuotedRemoteLocal => "NAT44_ICMPV4_QUOTED_REMOTE_LOCAL",
            Nat44TcpInboundRemoteQuotaExceeded => "NAT44_TCP_INBOUND_REMOTE_QUOTA_EXCEEDED",
            Nat44Icmpv4OuterDestinationMismatch => "NAT44_ICMPV4_OUTER_DESTINATION_MISMATCH",
            Nat44Icmpv4InsideSourceMismatch => "NAT44_ICMPV4_INSIDE_SOURCE_MISMATCH",
            Nat44Icmpv4EndHostSourceMismatch => "NAT44_ICMPV4_END_HOST_SOURCE_MISMATCH",
            ArpSenderNotOnLink => "ARP_SENDER_NOT_ON_LINK",
            Nat44UdpHostQuotaExceeded => "NAT44_UDP_HOST_QUOTA_EXCEEDED",
            Nat44TcpHostQuotaExceeded => "NAT44_TCP_HOST_QUOTA_EXCEEDED",
            Nat44Icmpv4TranslatedRateLimited => "NAT44_ICMPV4_TRANSLATED_RATE_LIMITED",
            Nat44Icmpv4FragNeededMtuInvalid => "NAT44_ICMPV4_FRAG_NEEDED_MTU_INVALID",
            Nat44IcmpRuntimeUnavailable => "NAT44_ICMP_RUNTIME_UNAVAILABLE",
            Nat44IcmpConfigMismatch => "NAT44_ICMP_CONFIG_MISMATCH",
            Nat44IcmpTypeUnsupported => "NAT44_ICMP_TYPE_UNSUPPORTED",
            Nat44IcmpFragmentUnsupported => "NAT44_ICMP_FRAGMENT_UNSUPPORTED",
            Nat44IcmpHeaderTruncated => "NAT44_ICMP_HEADER_TRUNCATED",
            Nat44IcmpCodeInvalid => "NAT44_ICMP_CODE_INVALID",
            Nat44IcmpChecksumInvalid => "NAT44_ICMP_CHECKSUM_INVALID",
            Nat44IcmpSourceForbidden => "NAT44_ICMP_SOURCE_FORBIDDEN",
            Nat44IcmpReverseAuthorityMismatch => "NAT44_ICMP_REVERSE_AUTHORITY_MISMATCH",
            Nat44IcmpMappingMiss => "NAT44_ICMP_MAPPING_MISS",
            Nat44IcmpFilterDenied => "NAT44_ICMP_FILTER_DENIED",
            Nat44IcmpMappingTableFull => "NAT44_ICMP_MAPPING_TABLE_FULL",
            Nat44IcmpPeerTableFull => "NAT44_ICMP_PEER_TABLE_FULL",
            Nat44IcmpIdentifierExhausted => "NAT44_ICMP_IDENTIFIER_EXHAUSTED",
            Nat44IcmpHostQuotaExceeded => "NAT44_ICMP_HOST_QUOTA_EXCEEDED",
            Nat44IcmpClockRegression => "NAT44_ICMP_CLOCK_REGRESSION",
            Nat44IcmpWrongIngress => "NAT44_ICMP_WRONG_INGRESS",
            Nat44IcmpWrongEgress => "NAT44_ICMP_WRONG_EGRESS",
            FirewallIcmpQueryInvalid => "FIREWALL_ICMP_QUERY_INVALID",
            FirewallIcmpReplyWithoutRequest => "FIREWALL_ICMP_REPLY_WITHOUT_REQUEST",
            Nat44UdpHostPeerQuotaExceeded => "NAT44_UDP_HOST_PEER_QUOTA_EXCEEDED",
            Nat44TcpHostSessionQuotaExceeded => "NAT44_TCP_HOST_SESSION_QUOTA_EXCEEDED",
            Nat44IcmpHostPeerQuotaExceeded => "NAT44_ICMP_HOST_PEER_QUOTA_EXCEEDED",
            Ipv4FragmentationNeeded => "IPV4_FRAGMENTATION_NEEDED",
            Ipv4FragmentationRequired => "IPV4_FRAGMENTATION_REQUIRED",
            Icmpv4EchoReplyExceedsMtu => "ICMPV4_ECHO_REPLY_EXCEEDS_MTU",
            Ipv4FrameExceedsMtu => "IPV4_FRAME_EXCEEDS_MTU",
            Ipv4FragmentationTooManyFragments => "IPV4_FRAGMENTATION_TOO_MANY_FRAGMENTS",
            Ipv4FragmentationQueueFull => "IPV4_FRAGMENTATION_QUEUE_FULL",
            Ipv4FragmentationDatagramTooLarge => "IPV4_FRAGMENTATION_DATAGRAM_TOO_LARGE",
            Ipv4FragmentationOffsetOverflow => "IPV4_FRAGMENTATION_OFFSET_OVERFLOW",
            Ipv4FragmentFirstDenied => "IPV4_FRAGMENT_FIRST_DENIED",
            Ipv4FragmentDuplicateFirst => "IPV4_FRAGMENT_DUPLICATE_FIRST",
            Ipv4FragmentTransportHeaderOverlap => "IPV4_FRAGMENT_TRANSPORT_HEADER_OVERLAP",
            Ipv4FragmentMalformed => "IPV4_FRAGMENT_MALFORMED",
            Ipv4FragmentTableFull => "IPV4_FRAGMENT_TABLE_FULL",
            Ipv4FragmentHostLimit => "IPV4_FRAGMENT_HOST_LIMIT",
            Ipv4FragmentHoldFull => "IPV4_FRAGMENT_HOLD_FULL",
            Ipv4FragmentHostHoldLimit => "IPV4_FRAGMENT_HOST_HOLD_LIMIT",
            Ipv4FragmentHoldTooLarge => "IPV4_FRAGMENT_HOLD_TOO_LARGE",
            Ipv4FragmentIngressLimit => "IPV4_FRAGMENT_INGRESS_LIMIT",
            Ipv4FragmentDatagramHoldLimit => "IPV4_FRAGMENT_DATAGRAM_HOLD_LIMIT",
            ArpHoldFull => "ARP_HOLD_FULL",
            ArpHoldHostLimit => "ARP_HOLD_HOST_LIMIT",
            ArpHoldTooLarge => "ARP_HOLD_TOO_LARGE",
            ArpHoldIngressLimit => "ARP_HOLD_INGRESS_LIMIT",
            Ipv4LocalProtocolUnreachable => "IPV4_LOCAL_PROTOCOL_UNREACHABLE",
            Ipv4LocalUdpPortUnreachable => "IPV4_LOCAL_UDP_PORT_UNREACHABLE",
            Ipv4LocalUdpInvalid => "IPV4_LOCAL_UDP_INVALID",
            Ipv4LocalTcpUnsupported => "IPV4_LOCAL_TCP_UNSUPPORTED",
            Ipv4SourceValidationFailed => "IPV4_SOURCE_VALIDATION_FAILED",
            Ipv4InputFirewallRuleDenied => "IPV4_INPUT_FIREWALL_RULE_DENIED",
            Ipv4InputFirewallDefaultDenied => "IPV4_INPUT_FIREWALL_DEFAULT_DENIED",
            Ipv6HeaderTruncated => "IPV6_HEADER_TRUNCATED",
            Ipv6VersionUnsupported => "IPV6_VERSION_UNSUPPORTED",
            Ipv6PayloadLengthExceedsPacket => "IPV6_PAYLOAD_LENGTH_EXCEEDS_PACKET",
            Ipv6IngressInterfaceUnknown => "IPV6_INGRESS_INTERFACE_UNKNOWN",
            Ipv6EthernetAddressInvalid => "IPV6_ETHERNET_ADDRESS_INVALID",
            Ipv6SourceInvalid => "IPV6_SOURCE_INVALID",
            Ipv6DestinationNotForwarded => "IPV6_DESTINATION_NOT_FORWARDED",
            Ipv6HopLimitExpired => "IPV6_HOP_LIMIT_EXPIRED",
            Ipv6PacketTooBig => "IPV6_PACKET_TOO_BIG",
            Ipv6LocalUnsupported => "IPV6_LOCAL_UNSUPPORTED",
            Ipv6ControlQueueFull => "IPV6_CONTROL_QUEUE_FULL",
            VlanUnknown => "VLAN_UNKNOWN",
            VlanNoRoom => "VLAN_NO_ROOM",
            VrfLeakIntoServices => "VRF_LEAK_INTO_SERVICES",
            Ipv6ForwardingBlocked => "IPV6_FORWARDING_BLOCKED",
            TunnelInnerInvalid => "TUNNEL_INNER_INVALID",
            TunnelNoRoom => "TUNNEL_NO_ROOM",
            TunnelNoRoute => "TUNNEL_NO_ROUTE",
            TunnelMtuExceeded => "TUNNEL_MTU_EXCEEDED",
            TunnelWrongIngress => "TUNNEL_WRONG_INGRESS",
            PppoeMalformed => "PPPOE_MALFORMED",
            PppoeUnknownSession => "PPPOE_UNKNOWN_SESSION",
            PppoeNotIp => "PPPOE_NOT_IP",
            PppoeNoRoom => "PPPOE_NO_ROOM",
            WireguardOuterInvalid => "WIREGUARD_OUTER_INVALID",
            WireguardUnknownSession => "WIREGUARD_UNKNOWN_SESSION",
            WireguardWrongEndpoint => "WIREGUARD_WRONG_ENDPOINT",
            WireguardAuthentication => "WIREGUARD_AUTHENTICATION",
            WireguardReplay => "WIREGUARD_REPLAY",
            WireguardInnerInvalid => "WIREGUARD_INNER_INVALID",
            WireguardNotAllowed => "WIREGUARD_NOT_ALLOWED",
            WireguardNoRoom => "WIREGUARD_NO_ROOM",
            WireguardKeepalive => "WIREGUARD_KEEPALIVE",
            WireguardNoPeer => "WIREGUARD_NO_PEER",
            WireguardNoSession => "WIREGUARD_NO_SESSION",
            WireguardNoRoute => "WIREGUARD_NO_ROUTE",
            WireguardQueueFull => "WIREGUARD_QUEUE_FULL",
            WireguardUnderlyingUnsupported => "WIREGUARD_UNDERLYING_UNSUPPORTED",
            WireguardMtuExceeded => "WIREGUARD_MTU_EXCEEDED",
            FirewallIcmpv6Unrelated => "FIREWALL_ICMPV6_UNRELATED",
            RouteDiscard => "ROUTE_DISCARD",
            Nat44Ipv4IdRateExceeded => "NAT44_IPV4_ID_RATE_EXCEEDED",
            BridgeDropped => "BRIDGE_DROPPED",
            OverlayInvalid => "OVERLAY_INVALID",
            OverlayUnknownPeer => "OVERLAY_UNKNOWN_PEER",
            OverlayMtuExceeded => "OVERLAY_MTU_EXCEEDED",
            OverlayNoRoute => "OVERLAY_NO_ROUTE",
            OverlayUnderlayUnsupported => "OVERLAY_UNDERLAY_UNSUPPORTED",
            OverlayNoRoom => "OVERLAY_NO_ROOM",
            Srv6HeaderInvalid => "SRV6_HEADER_INVALID",
            Srv6ParameterProblem => "SRV6_PARAMETER_PROBLEM",
            Srv6NoRoom => "SRV6_NO_ROOM",
            Srv6VrfUnknown => "SRV6_VRF_UNKNOWN",
            Srv6ToRouter => "SRV6_TO_ROUTER",
            Srv6NoRoute => "SRV6_NO_ROUTE",
            Srv6MtuExceeded => "SRV6_MTU_EXCEEDED",
            BridgeMemberMtuExceeded => "BRIDGE_MEMBER_MTU_EXCEEDED",
        }
    }
}

// `ALL` is contiguous from code 1; a gap or reordering fails to compile.
const _: () = {
    let mut index = 0;
    while index < DropReason::ALL.len() {
        assert!(DropReason::ALL[index] as usize == index + 1);
        index += 1;
    }
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SnapshotError {
    DuplicateRoute,
    DuplicateInterface,
    DuplicateNeighbor,
    RouteUnknownInterface,
    NeighborUnknownInterface,
    DuplicateLocalIpv4Binding,
    LocalIpv4BindingUnknownInterface,
    LocalIpv4BindingUnspecified,
    /// An interface MTU is below [`crate::IPV4_MIN_MTU`] (RFC 791).
    InterfaceMtuBelowMinimum,
    /// A source validation binding names an interface the snapshot does
    /// not have (URPF).
    SourceValidationUnknownInterface,
    /// Two source validation bindings name the same interface (URPF).
    DuplicateSourceValidation,
    /// Borrowed source validation bindings are not sorted by interface
    /// (URPF; [`ValidatedForwardingOwner::with_source_validation`] sorts).
    SourceValidationUnsorted,
    /// An input firewall rule (INPUT-FW) has id 0, repeats an id, or
    /// names an ingress interface the snapshot does not have.
    InputFirewall(crate::InputFirewallError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4OriginPolicy {
    default_ttl: u8,
    echo_reply: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Ipv4OriginPolicyError {
    DefaultTtlZero,
}

impl Ipv4OriginPolicy {
    pub const fn new(default_ttl: u8) -> Result<Self, Ipv4OriginPolicyError> {
        if default_ttl == 0 {
            return Err(Ipv4OriginPolicyError::DefaultTtlZero);
        }
        Ok(Self {
            default_ttl,
            echo_reply: true,
        })
    }

    #[must_use]
    pub const fn default_ttl(self) -> u8 {
        self.default_ttl
    }

    /// Returns this policy with the local Echo responder enabled or disabled.
    ///
    /// RFC 1812 §4.3.3.6 asks for an option to silently ignore all Echo
    /// Requests that defaults to answering them. When disabled, a valid Echo
    /// Request to a router address is dropped as
    /// [`DropReason::Icmpv4EchoDisabled`] without any reply.
    #[must_use]
    pub const fn with_echo_reply(self, enabled: bool) -> Self {
        Self {
            echo_reply: enabled,
            ..self
        }
    }

    /// Whether valid Echo Requests to a router address are answered.
    #[must_use]
    pub const fn echo_reply(self) -> bool {
        self.echo_reply
    }
}

impl Default for Ipv4OriginPolicy {
    fn default() -> Self {
        Self {
            default_ttl: 64,
            echo_reply: true,
        }
    }
}

/// ARP receive policy of the forwarding snapshot.
///
/// The default is RFC 826 behavior: the merge and reply algorithm places no
/// condition on the sender's protocol address, so every valid ARP packet
/// from a host sender is merged or learned and, if it targets a router
/// address on the ingress, answered. ARP-031 on-link sender hardening is an
/// opt-in (owner decision 2026-11-02 「rfc準きょで」; the reading "RFC default,
/// hardening opt-in" is the coordinator's). The router's own addresses are
/// probed, announced and defended by the neighbor process, not here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpPolicy {
    require_on_link_sender: bool,
}

impl Default for ArpPolicy {
    fn default() -> Self {
        Self::RFC826
    }
}

impl ArpPolicy {
    /// RFC 826: no condition on the sender's protocol address.
    pub const RFC826: Self = Self {
        require_on_link_sender: false,
    };

    /// Returns this policy with the ARP-031 on-link sender rule enabled or
    /// disabled.
    ///
    /// When enabled, an ARP Request or Reply (gratuitous included) whose
    /// sender is a host outside every direct route out of the ingress and
    /// not one of its gateways is dropped as
    /// [`DropReason::ArpSenderNotOnLink`] without learning, merging,
    /// replying, or moving the resolution clock. Static neighbors, the
    /// router's own address, and non-host senders (the RFC 5227 probe
    /// sender 0.0.0.0, connected network or broadcast addresses) keep their
    /// dispositions either way.
    #[must_use]
    pub const fn with_require_on_link_sender(self, enabled: bool) -> Self {
        let _ = self;
        Self {
            require_on_link_sender: enabled,
        }
    }

    /// Whether ARP from off-link senders is dropped (ARP-031 hardening).
    #[must_use]
    pub const fn require_on_link_sender(self) -> bool {
        self.require_on_link_sender
    }
}

#[derive(Clone, Copy)]
pub struct ForwardingSnapshot<'a> {
    pub(crate) routes: &'a [Route],
    pub(crate) interfaces: &'a [Interface],
    pub(crate) neighbors: &'a [Neighbor],
    pub(crate) local_ipv4: &'a [LocalIpv4Binding],
    pub(crate) ipv4_origin: Ipv4OriginPolicy,
    pub(crate) arp: ArpPolicy,
    /// Per-interface source validation (URPF), sorted by interface, every
    /// mode other than [`SourceValidation::Off`]. Empty (the RFC 1812
    /// §5.3.8 default) costs the packet path one branch.
    source_validation: &'a [SourceValidationBinding],
    /// Input firewall rules (INPUT-FW), first match, judged only for
    /// datagrams addressed to the router. Empty with an `Accept` default
    /// (the RFC behavior) costs the local path one branch and transit
    /// nothing.
    input_firewall_rules: &'a [crate::InputFirewallRule],
    /// The input firewall action of a local datagram no rule matches. In
    /// the padding after the ARP and IPv4 origin policies.
    input_firewall_default: crate::InputFirewallAction,
    /// Whether `index` holds the per-ingress lists of exactly
    /// `input_firewall_rules` (an owner's own rules). Cleared by
    /// [`Self::with_input_firewall`], whose rules the owner's lists do not
    /// describe, so those walk linearly. Also in the padding.
    input_firewall_indexed: bool,
    /// Whether every valid ARP packet goes to the control side instead of
    /// being learned or answered here
    /// ([`ForwardingSnapshot::with_arp_to_control`]).
    arp_to_control: bool,
    /// Whether traffic addressed to the router goes to the control side whole
    /// ([`ForwardingSnapshot::with_local_to_control`]).
    pub(crate) local_to_control: bool,
    /// The IPv6 tables ([`ForwardingSnapshot::with_ipv6`]); without them IPv6
    /// frames are dropped as an unsupported Ethernet type.
    pub(crate) ipv6: Option<&'a crate::Ipv6Fib>,
    /// Whether IPv6 forwarded into or within this VRF is dropped
    /// ([`ForwardingSnapshot::with_ipv6_forwarding_blocked`]).
    pub(crate) ipv6_forwarding_blocked: bool,
    /// Interfaces whose packets the router's own stack sent
    /// ([`ForwardingSnapshot::with_kernel_ingress`]).
    pub(crate) kernel_ingress: &'a [IfId],
    /// The same as a bitmap by interface id, when the caller gave one
    /// ([`ForwardingSnapshot::with_kernel_ingress_bits`]).
    pub(crate) kernel_ingress_bits: &'a [u64],
    /// IPv4 in IPv6 tunnels ([`ForwardingSnapshot::with_tunnels`]).
    pub(crate) tunnels: &'a [crate::Ipv4InIpv6Tunnel],
    /// Bridge members that carry frames inside IP
    /// ([`ForwardingSnapshot::with_overlays`]).
    pub(crate) overlays: &'a [crate::Overlay],
    /// The router's SRv6 SIDs ([`ForwardingSnapshot::with_srv6`]).
    pub(crate) srv6: Option<&'a crate::Srv6Table>,
    /// Next hops the control side could not resolve (interface, address): a
    /// datagram to one gets Host Unreachable (RFC 1812 5.2.7.1).
    pub(crate) unreachable: &'a [(IfId, crate::Ipv4Address)],
    /// PPPoE sessions ([`ForwardingSnapshot::with_pppoe`]).
    pub(crate) pppoe: &'a [crate::PppoeSession],
    /// Interfaces that lower the MSS of TCP ([`ForwardingSnapshot::with_tcp_mss`]).
    pub(crate) tcp_mss: &'a [crate::TcpMssClamp],
    /// VLAN sub-interfaces ([`ForwardingSnapshot::with_vlans`]).
    pub(crate) vlans: &'a [crate::VlanBinding],
    /// Frames for the control side ([`ForwardingSnapshot::with_punt_frames`]).
    pub(crate) punt: &'a [crate::PuntFrameMatch],
    /// The time NAT, firewall and ICMP limits count by when no ARP resolution
    /// runtime gives one ([`ForwardingSnapshot::with_now`]).
    pub(crate) now: MonotonicMillis,
    /// The route every IPv4 destination takes instead of its own, for a packet an
    /// SRv6 End.DX4 SID unwrapped ([`ForwardingSnapshot::with_ipv4_via`]).
    ipv4_via: Option<Route>,
    /// Per-VRF snapshots and which one each ingress interface uses
    /// ([`ForwardingSnapshot::with_vrfs`]).
    vrfs: Option<VrfSnapshots<'a>>,
    /// Publication-time lookup indexes over exactly these slices, present
    /// only for snapshots borrowed from a [`ValidatedForwardingOwner`].
    /// Without it every lookup uses the linear reference (PERF-002).
    index: Option<&'a ForwardingIndex>,
    authority: u64,
}

const VALIDATED_OWNER_AUTHORITY_BIT: u64 = 1 << 63;

/// See [`ForwardingSnapshot::with_vrfs`].
#[derive(Clone, Copy)]
struct VrfSnapshots<'a> {
    snapshots: &'a [ForwardingSnapshot<'a>],
    by_ingress: &'a [u16],
}

impl std::fmt::Debug for ForwardingSnapshot<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ForwardingSnapshot")
            .field(
                "routes_len",
                &self
                    .index
                    .map_or(self.routes.len(), |index| index.routes().len()),
            )
            .field("interfaces_len", &self.interfaces.len())
            .field("neighbors_len", &self.neighbors.len())
            .field("local_ipv4_len", &self.local_ipv4.len())
            .field("ipv4_origin", &self.ipv4_origin)
            .field("arp", &self.arp)
            .field("source_validation_len", &self.source_validation.len())
            .field("input_firewall_rules_len", &self.input_firewall_rules.len())
            .field("input_firewall_default", &self.input_firewall_default)
            .finish_non_exhaustive()
    }
}

/// Immutable validated forwarding tables owned by the cold publication path.
///
/// Construction consumes caller-allocated boxes, validates them once, and
/// builds the lookup indexes every packet path search uses (route LPM,
/// interface, local address, static neighbor, connected boundary, gateway,
/// and on-link sender; PERF-002). The indexes are snapshot memory owned
/// here ([`Self::index_heap_bytes`]). [`Self::snapshot`] is then an
/// infallible O(1) borrow scoped to this owner.
///
/// ```compile_fail
/// use ruster_core::{ForwardingSnapshot, ValidatedForwardingOwner};
///
/// fn escape(owner: &ValidatedForwardingOwner) -> ForwardingSnapshot<'static> {
///     owner.snapshot()
/// }
/// ```
pub struct ValidatedForwardingOwner {
    interfaces: Box<[Interface]>,
    neighbors: Box<[Neighbor]>,
    local_ipv4: Box<[LocalIpv4Binding]>,
    ipv4_origin: Ipv4OriginPolicy,
    arp: ArpPolicy,
    source_validation: Box<[SourceValidationBinding]>,
    input_firewall_rules: Box<[crate::InputFirewallRule]>,
    input_firewall_default: crate::InputFirewallAction,
    index: ForwardingIndex,
    authority: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ValidatedForwardingOwnerError {
    Snapshot(SnapshotError),
    PublicationNonceExhausted,
}

impl std::fmt::Debug for ValidatedForwardingOwner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ValidatedForwardingOwner")
            .field("routes_len", &self.routes().len())
            .field("interfaces_len", &self.interfaces.len())
            .field("neighbors_len", &self.neighbors.len())
            .field("local_ipv4_len", &self.local_ipv4.len())
            .field("ipv4_origin", &self.ipv4_origin)
            .field("arp", &self.arp)
            .field("source_validation_len", &self.source_validation.len())
            .field("input_firewall_rules_len", &self.input_firewall_rules.len())
            .field("input_firewall_default", &self.input_firewall_default)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "validation-test-hooks"))]
std::thread_local! {
    static FULL_FORWARDING_VALIDATIONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Returns and resets the current thread's full forwarding validation count.
#[cfg(feature = "validation-test-hooks")]
#[doc(hidden)]
pub fn take_full_forwarding_validation_count() -> usize {
    FULL_FORWARDING_VALIDATIONS.with(|count| count.replace(0))
}

/// The index of the first key that an earlier one equals.
fn first_repeat<K: Ord>(keys: impl Iterator<Item = K>) -> Option<usize> {
    let mut sorted: Vec<(K, usize)> = keys.zip(0..).collect();
    sorted.sort_unstable();
    sorted
        .windows(2)
        .filter(|pair| pair[0].0 == pair[1].0)
        .map(|pair| pair[1].1)
        .min()
}

impl<'a> ForwardingSnapshot<'a> {
    pub fn new(
        routes: &'a [Route],
        interfaces: &'a [Interface],
        neighbors: &'a [Neighbor],
        local_ipv4: &'a [LocalIpv4Binding],
    ) -> Result<Self, SnapshotError> {
        Self::with_ipv4_origin_policy(
            routes,
            interfaces,
            neighbors,
            local_ipv4,
            Ipv4OriginPolicy::default(),
        )
    }

    pub fn with_ipv4_origin_policy(
        routes: &'a [Route],
        interfaces: &'a [Interface],
        neighbors: &'a [Neighbor],
        local_ipv4: &'a [LocalIpv4Binding],
        ipv4_origin: Ipv4OriginPolicy,
    ) -> Result<Self, SnapshotError> {
        #[cfg(any(test, feature = "validation-test-hooks"))]
        FULL_FORWARDING_VALIDATIONS.with(|count| count.set(count.get().saturating_add(1)));
        // Each list is checked in slice order and the first entry in error decides,
        // a repeat before an unknown interface. Repeats are found by sorting the
        // keys, so a table of many routes costs `n log n`, not `n * n`.
        let mut ids: Vec<IfId> = interfaces.iter().map(|interface| interface.id).collect();
        ids.sort_unstable();
        let known = |id: IfId| ids.binary_search(&id).is_ok();

        let repeat = first_repeat(routes.iter().map(|r| (r.prefix(), r.prefix_len())));
        let unknown = routes.iter().position(|route| {
            !known(route.egress()) && !matches!(route.egress(), IfId::DISCARD | IfId::REJECT)
        });
        match (repeat, unknown) {
            (Some(repeat), Some(unknown)) if unknown < repeat => {
                return Err(SnapshotError::RouteUnknownInterface)
            }
            (Some(_), _) => return Err(SnapshotError::DuplicateRoute),
            (None, Some(_)) => return Err(SnapshotError::RouteUnknownInterface),
            (None, None) => {}
        }

        let repeat = first_repeat(interfaces.iter().map(|interface| interface.id));
        let small = interfaces
            .iter()
            .position(|interface| interface.mtu < crate::IPV4_MIN_MTU);
        match (repeat, small) {
            (Some(repeat), Some(small)) if small < repeat => {
                return Err(SnapshotError::InterfaceMtuBelowMinimum)
            }
            (Some(_), _) => return Err(SnapshotError::DuplicateInterface),
            (None, Some(_)) => return Err(SnapshotError::InterfaceMtuBelowMinimum),
            (None, None) => {}
        }

        let repeat = first_repeat(neighbors.iter().map(|n| (n.interface, n.target)));
        let unknown = neighbors.iter().position(|n| !known(n.interface));
        match (repeat, unknown) {
            (Some(repeat), Some(unknown)) if unknown < repeat => {
                return Err(SnapshotError::NeighborUnknownInterface)
            }
            (Some(_), _) => return Err(SnapshotError::DuplicateNeighbor),
            (None, Some(_)) => return Err(SnapshotError::NeighborUnknownInterface),
            (None, None) => {}
        }

        // Per entry: unspecified, then a repeat (of the interface or of the
        // address), then an unknown interface.
        let unspecified = local_ipv4.iter().position(|b| b.address.is_unspecified());
        let repeat = match (
            first_repeat(local_ipv4.iter().map(|binding| binding.interface)),
            first_repeat(local_ipv4.iter().map(|binding| binding.address)),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let unknown = local_ipv4.iter().position(|b| !known(b.interface));
        let first = [
            (unspecified, SnapshotError::LocalIpv4BindingUnspecified),
            (repeat, SnapshotError::DuplicateLocalIpv4Binding),
            (unknown, SnapshotError::LocalIpv4BindingUnknownInterface),
        ]
        .into_iter()
        .filter_map(|(at, error)| Some((at?, error)))
        // The earliest entry; among its errors, the first listed.
        .min_by_key(|(at, _)| *at);
        if let Some((_, error)) = first {
            return Err(error);
        }
        Ok(Self {
            routes,
            interfaces,
            neighbors,
            local_ipv4,
            ipv4_origin,
            arp: ArpPolicy::RFC826,
            source_validation: &[],
            input_firewall_rules: &[],
            input_firewall_default: crate::InputFirewallAction::Accept,
            input_firewall_indexed: false,
            arp_to_control: false,
            local_to_control: false,
            ipv6: None,
            ipv6_forwarding_blocked: false,
            kernel_ingress: &[],
            kernel_ingress_bits: &[],
            tunnels: &[],
            overlays: &[],
            srv6: None,
            unreachable: &[],
            pppoe: &[],
            tcp_mss: &[],
            vlans: &[],
            punt: &[],
            now: MonotonicMillis(0),
            ipv4_via: None,
            vrfs: None,
            index: None,
            authority: calculate_snapshot_authority(
                routes,
                interfaces,
                neighbors,
                local_ipv4,
                ipv4_origin,
                ArpPolicy::RFC826,
                &[],
                &[],
                crate::InputFirewallAction::Accept,
            ),
        })
    }

    /// Returns this snapshot with `arp` as its ARP receive policy (default
    /// [`ArpPolicy::RFC826`]). A snapshot not borrowed from a
    /// [`ValidatedForwardingOwner`] recomputes its authority, so two
    /// snapshots of the same tables with different ARP policies are never
    /// the same authority.
    ///
    /// For tests and benches that borrow tables directly. Production code
    /// sets the policy on the owner
    /// ([`ValidatedForwardingOwner::with_arp_policy`], from the validated
    /// `[arp]` config through the publication plan), whose snapshots carry
    /// it.
    #[must_use]
    pub fn with_arp_policy(self, arp: ArpPolicy) -> Self {
        let authority = if self.authority & VALIDATED_OWNER_AUTHORITY_BIT == 0 {
            calculate_snapshot_authority(
                self.routes,
                self.interfaces,
                self.neighbors,
                self.local_ipv4,
                self.ipv4_origin,
                arp,
                self.source_validation,
                self.input_firewall_rules,
                self.input_firewall_default,
            )
        } else {
            self.authority
        };
        Self {
            arp,
            authority,
            ..self
        }
    }

    /// Returns this snapshot with ARP handed to the control side when `on`.
    ///
    /// Each valid ARP packet (after the sender hardware address checks) is
    /// consumed as [`ConsumeReason::ArpControl`] without learning or a
    /// reply, and reported as [`TraceEvent::ArpToControl`] so the caller
    /// can pass it to the neighbor process (docs/design/fe-ce-split.md:
    /// ARP/ND belongs to the control side).
    #[must_use]
    pub fn with_arp_to_control(self, on: bool) -> Self {
        Self {
            arp_to_control: on,
            ..self
        }
    }

    /// Decides each received packet with the snapshot of its ingress interface's VRF:
    /// `snapshots[by_ingress[ingress]]`. An ingress outside `by_ingress`, or an index
    /// outside `snapshots`, uses this snapshot. Every VRF runs on this clock. Each VRF's snapshot holds that VRF's
    /// routes and local addresses, and every interface and neighbor, so a route may
    /// leave through an interface of another VRF.
    #[must_use]
    pub fn with_vrfs(self, snapshots: &'a [ForwardingSnapshot<'a>], by_ingress: &'a [u16]) -> Self {
        Self {
            vrfs: Some(VrfSnapshots {
                snapshots,
                by_ingress,
            }),
            ..self
        }
    }

    /// Whether the VRFs other than this one (with [`Self::with_vrfs`]) have other
    /// routes, or are other VRFs, in `other`.
    pub(crate) fn other_vrfs_differ(&self, other: &ForwardingSnapshot<'_>) -> bool {
        let others = |snapshot: &ForwardingSnapshot<'a>| -> &[ForwardingSnapshot<'a>] {
            snapshot
                .vrfs
                .as_ref()
                .and_then(|vrfs| vrfs.snapshots.get(1..))
                .unwrap_or(&[])
        };
        let (a, b) = (
            others(self),
            other
                .vrfs
                .as_ref()
                .and_then(|v| v.snapshots.get(1..))
                .unwrap_or(&[]),
        );
        a.len() != b.len()
            || a.iter()
                .zip(b)
                .any(|(x, y)| x.ipv4_routes_differ(y) || x.ipv6 != y.ipv6)
    }

    /// The snapshot a packet received on `ingress` is decided with.
    pub(crate) fn for_ingress(&self, ingress: IfId) -> &ForwardingSnapshot<'a> {
        self.vrfs
            .as_ref()
            .and_then(|vrfs| {
                let index = *vrfs.by_ingress.get(usize::from(ingress.0))?;
                vrfs.snapshots.get(usize::from(index))
            })
            .unwrap_or(self)
    }

    /// The index of the VRF (with [`Self::with_vrfs`]) a packet received on
    /// `ingress` is decided in: 0, this snapshot's, when there is none.
    pub(crate) fn vrf_of(&self, ingress: IfId) -> u16 {
        self.vrfs
            .as_ref()
            .and_then(|vrfs| {
                let index = *vrfs.by_ingress.get(usize::from(ingress.0))?;
                vrfs.snapshots.get(usize::from(index))?;
                Some(index)
            })
            .unwrap_or(0)
    }

    /// The snapshot of VRF `index`: with [`Self::with_vrfs`], that snapshot;
    /// without, this one for index 0. `None` for a VRF there is not.
    pub(crate) fn vrf_snapshot(&self, index: u16) -> Option<&ForwardingSnapshot<'a>> {
        match &self.vrfs {
            Some(vrfs) => vrfs.snapshots.get(usize::from(index)),
            None => (index == 0).then_some(self),
        }
    }

    /// [`Self::vrf_snapshot`], or this one.
    pub(crate) fn for_vrf(&self, index: u16) -> &ForwardingSnapshot<'a> {
        self.vrf_snapshot(index).unwrap_or(self)
    }

    /// Copies every IPv4 and IPv6 packet addressed to the router, after the input
    /// firewall, into the control queue of [`forward_batch_with_control`] as
    /// [`crate::ControlKind::Local`], instead of answering it here (no Echo Reply, no
    /// Port Unreachable): the kernel behind the control side terminates it.
    #[must_use]
    pub fn with_local_to_control(self, on: bool) -> Self {
        Self {
            local_to_control: on,
            ..self
        }
    }

    /// Takes VLAN tags off received frames and puts them on sent ones, by `vlans`
    /// (see [`crate::VlanBinding`]). Only the outer snapshot's bindings count when
    /// [`ForwardingSnapshot::with_vrfs`] is used.
    #[must_use]
    pub fn with_vlans(self, vlans: &'a [crate::VlanBinding]) -> Self {
        Self { vlans, ..self }
    }

    /// The time of this batch, for NAT, firewall and ICMP error state when no ARP
    /// resolution runtime is given.
    #[must_use]
    pub fn with_now(self, now: MonotonicMillis) -> Self {
        Self { now, ..self }
    }

    /// The same snapshot, in which an IPv4 packet goes out of `egress` to
    /// `next_hop` whatever its destination, and is never the router's (an SRv6
    /// End.DX4 SID's adjacency). Lookups of other addresses (the source's, for
    /// the ingress checks) are as before.
    pub(crate) fn with_ipv4_via(self, egress: IfId, next_hop: crate::Ipv4Address) -> Self {
        let via = Route::new(
            crate::Ipv4Address::from_octets([0; 4]),
            0,
            egress,
            Some(next_hop),
        );
        Self {
            ipv4_via: via.ok(),
            ..self
        }
    }

    /// The route an IPv4 packet to `destination` takes: its longest-prefix route,
    /// or the one [`ForwardingSnapshot::with_ipv4_via`] gave.
    #[inline]
    pub(crate) fn destination_route(&self, destination: crate::Ipv4Address) -> Option<Route> {
        self.ipv4_via.or_else(|| self.route_lookup(destination))
    }

    /// Drops every IPv6 packet that would be forwarded within this snapshot's VRF or
    /// into it ([`DropReason::Ipv6ForwardingBlocked`]); Neighbor Discovery and traffic
    /// to the router still go on. With [`ForwardingSnapshot::with_vrfs`], it is
    /// the outer snapshot's that counts: a packet entering or leaving through one of
    /// its VRF's interfaces is dropped. It counts only when no firewall configuration
    /// is given for the batch: with one, IPv6 goes through the firewall's rules.
    #[must_use]
    pub fn with_ipv6_forwarding_blocked(self, on: bool) -> Self {
        Self {
            ipv6_forwarding_blocked: on,
            ..self
        }
    }

    /// Marks the interfaces through which the router's own stack (the kernel behind
    /// a TUN) sends. Their packets are the router's own, not forwarded ones: TTL and
    /// Hop Limit are neither checked nor decreased, the router's addresses are
    /// valid sources, and ICMP errors about them go back to the router
    /// (`docs/design/fe-ce-split.md`, "IPの通信: kernelは内側のホスト").
    ///
    /// Set it on every VRF's snapshot given to [`Self::with_vrfs`] as well: each
    /// packet is decided with its ingress VRF's snapshot.
    #[must_use]
    pub fn with_kernel_ingress(self, kernel_ingress: &'a [IfId]) -> Self {
        Self {
            kernel_ingress,
            ..self
        }
    }

    /// The interfaces of [`Self::with_kernel_ingress`] as a bitmap (bit `id % 64`
    /// of word `id / 64`), which every packet then looks up instead of going
    /// through the list: with many VRFs the list is long. It must name exactly
    /// those interfaces; [`kernel_ingress_bits`] makes it.
    #[must_use]
    pub fn with_kernel_ingress_bits(self, kernel_ingress_bits: &'a [u64]) -> Self {
        Self {
            kernel_ingress_bits,
            ..self
        }
    }

    /// Where a packet the router itself sends to `destination` goes: the route's
    /// egress interface and its MAC, the next hop, and the next hop's MAC when the
    /// neighbor table has it. `None` without a route (or IPv6 tables, for IPv6).
    #[must_use]
    pub fn origin(&self, destination: std::net::IpAddr) -> Option<crate::Origin> {
        let (egress, next_hop, destination_mac) = match destination {
            std::net::IpAddr::V4(address) => {
                let target = crate::Ipv4Address::from_octets(address.octets());
                let route = self.route_lookup(target)?;
                let hop = route.next_hop().unwrap_or(target);
                let mac = self
                    .static_neighbor(route.egress(), hop)
                    .map(|n| n.mac)
                    .or(crate::pppoe::of(self.pppoe, route.egress()).map(|s| s.peer));
                (
                    route.egress(),
                    std::net::IpAddr::V4(hop.octets().into()),
                    mac,
                )
            }
            std::net::IpAddr::V6(address) => {
                let (egress, hop, mac) = self.ipv6?.origin(address.octets())?;
                let mac = mac.or(crate::pppoe::of(self.pppoe, egress).map(|s| s.peer));
                (egress, std::net::IpAddr::V6(hop.into()), mac)
            }
        };
        let source_mac = self.interface(egress)?.mac;
        Some(crate::Origin {
            egress,
            source_mac,
            next_hop,
            destination_mac,
        })
    }

    /// The kernel interface of `vrf`'s VRF, among [`Self::with_kernel_ingress`].
    pub(crate) fn kernel_interface_of(&self, vrf: &ForwardingSnapshot<'_>) -> Option<IfId> {
        self.kernel_ingress
            .iter()
            .copied()
            .find(|&kernel| self.for_ingress(kernel).authority() == vrf.authority())
    }

    /// Whether `ingress` is one of [`Self::with_kernel_ingress`].
    pub(crate) fn is_kernel_ingress(&self, ingress: IfId) -> bool {
        if self.kernel_ingress_bits.is_empty() {
            return self.kernel_ingress.contains(&ingress);
        }
        let id = usize::from(ingress.0);
        self.kernel_ingress_bits
            .get(id / 64)
            .is_some_and(|word| word >> (id % 64) & 1 == 1)
    }

    /// Next hops the control side could not resolve (interface, address): a
    /// datagram to one gets Host Unreachable instead of a resolve request.
    #[must_use]
    pub fn with_unreachable_neighbors(self, unreachable: &'a [(IfId, crate::Ipv4Address)]) -> Self {
        Self {
            unreachable,
            ..self
        }
    }

    /// Next hops the control side could not resolve; see
    /// [`ForwardingSnapshot::with_unreachable_neighbors`].
    pub(crate) fn is_unreachable_neighbor(
        &self,
        interface: IfId,
        target: crate::Ipv4Address,
    ) -> bool {
        self.unreachable.contains(&(interface, target))
    }

    /// Sends IPv4 routed to a tunnel's interface inside IPv6 and unwraps the
    /// tunnels' IPv6 packets (see [`crate::Ipv4InIpv6Tunnel`]). With
    /// [`ForwardingSnapshot::with_vrfs`], the outer snapshot's count, and the outer
    /// packets are routed by its IPv6 table.
    #[must_use]
    pub fn with_tunnels(self, tunnels: &'a [crate::Ipv4InIpv6Tunnel]) -> Self {
        Self { tunnels, ..self }
    }

    /// Unwraps the outer packets of bridge members that carry frames inside IP, and
    /// wraps the frames bridged to them (see [`crate::Overlay`]). The outer
    /// snapshot's count, and the outer packets are routed by its tables.
    #[must_use]
    pub fn with_overlays(self, overlays: &'a [crate::Overlay]) -> Self {
        Self { overlays, ..self }
    }

    /// Handles the IPv6 packets to the router's SRv6 SIDs in `srv6`, and wraps the
    /// packets routed to its SR policies' interfaces (see [`crate::Srv6Table`]). The
    /// outer snapshot's SIDs count (they are the default VRF's). Give the same table
    /// to the outer snapshot and to every VRF's: a route in a VRF finds the policy
    /// in its own snapshot, and the outer one wraps the packet.
    #[must_use]
    pub fn with_srv6(self, srv6: &'a crate::Srv6Table) -> Self {
        Self {
            srv6: Some(srv6),
            ..self
        }
    }

    /// The overlay whose interface is `member`, if any.
    #[must_use]
    pub fn overlay(&self, member: IfId) -> Option<&'a crate::Overlay> {
        crate::overlay::of(self.overlays, member)
    }

    /// For a `frame` (Ethernet) bridged to `member` for its remote end `remote`
    /// (one of [`crate::Overlay::remotes`]): the outer header to put before it and
    /// the interface (a port or VLAN sub-interface) to send the result out of.
    /// `None` when `member` is no overlay. `irb` tells the bridges' own interfaces;
    /// a next hop missing from the neighbor table is recorded in `trace`. Cold path.
    pub fn overlay_header<T: TraceSink>(
        &self,
        member: IfId,
        remote: std::net::IpAddr,
        frame: &[u8],
        irb: impl Fn(IfId) -> bool,
        trace: &mut T,
    ) -> Option<Result<crate::OverlayHeader, DropReason>> {
        let overlay = crate::overlay::of(self.overlays, member)?;
        Some(match self.vrf_snapshot(overlay.vrf) {
            Some(underlay) => {
                crate::overlay::header(self, underlay, overlay, remote, frame, irb, trace)
            }
            None => Err(DropReason::OverlayNoRoute),
        })
    }

    /// [`Self::overlay_header`], with the outer packet routed by `underlays[i]` for
    /// an overlay in VRF `i` (the snapshots of every VRF, in their order), when this
    /// snapshot was not given them with [`Self::with_vrfs`].
    pub fn overlay_header_in<T: TraceSink>(
        &self,
        underlays: &[ForwardingSnapshot<'_>],
        member: IfId,
        remote: std::net::IpAddr,
        frame: &[u8],
        irb: impl Fn(IfId) -> bool,
        trace: &mut T,
    ) -> Option<Result<crate::OverlayHeader, DropReason>> {
        let overlay = crate::overlay::of(self.overlays, member)?;
        let underlay = underlays.get(usize::from(overlay.vrf));
        Some(match underlay {
            Some(underlay) => {
                crate::overlay::header(self, underlay, overlay, remote, frame, irb, trace)
            }
            None => Err(DropReason::OverlayNoRoute),
        })
    }

    /// Sends packets routed to a PPPoE session's interface in that session and
    /// takes the sessions' frames out (see [`crate::PppoeSession`]); the outer
    /// snapshot's count with [`ForwardingSnapshot::with_vrfs`].
    #[must_use]
    pub fn with_pppoe(self, pppoe: &'a [crate::PppoeSession]) -> Self {
        Self { pppoe, ..self }
    }

    /// Lowers the MSS of the TCP connections opened through the interfaces of
    /// `tcp_mss` (see [`crate::TcpMssClamp`]); the outer snapshot's count.
    #[must_use]
    pub fn with_tcp_mss(self, tcp_mss: &'a [crate::TcpMssClamp]) -> Self {
        Self { tcp_mss, ..self }
    }

    /// Copies the frames `punt` matches into the control queue instead of
    /// forwarding them (see [`crate::PuntFrameMatch`]); the outer snapshot's count.
    #[must_use]
    pub fn with_punt_frames(self, punt: &'a [crate::PuntFrameMatch]) -> Self {
        Self { punt, ..self }
    }

    /// Forwards IPv6 by `fib` (see [`crate::Ipv6Fib`]).
    #[must_use]
    pub fn with_ipv6(self, fib: &'a crate::Ipv6Fib) -> Self {
        Self {
            ipv6: Some(fib),
            ..self
        }
    }

    /// The ARP receive policy.
    #[must_use]
    pub const fn arp_policy(&self) -> ArpPolicy {
        self.arp
    }

    /// Returns this snapshot with `bindings` as its per-interface source
    /// validation (URPF; default: every interface
    /// [`SourceValidation::Off`]). `bindings` must be sorted by interface,
    /// name only interfaces of this snapshot, and name each at most once;
    /// an interface without a binding is off. A snapshot not borrowed from
    /// a [`ValidatedForwardingOwner`] recomputes its authority.
    ///
    /// For tests and benches that borrow tables directly. Production code
    /// sets the bindings on the owner
    /// ([`ValidatedForwardingOwner::with_source_validation`]).
    pub fn with_source_validation(
        self,
        bindings: &'a [SourceValidationBinding],
    ) -> Result<Self, SnapshotError> {
        check_source_validation(self.interfaces, bindings)?;
        if bindings
            .windows(2)
            .any(|pair| pair[0].interface >= pair[1].interface)
        {
            return Err(SnapshotError::SourceValidationUnsorted);
        }
        let authority = if self.authority & VALIDATED_OWNER_AUTHORITY_BIT == 0 {
            calculate_snapshot_authority(
                self.routes,
                self.interfaces,
                self.neighbors,
                self.local_ipv4,
                self.ipv4_origin,
                self.arp,
                bindings,
                self.input_firewall_rules,
                self.input_firewall_default,
            )
        } else {
            self.authority
        };
        Ok(Self {
            source_validation: bindings,
            authority,
            ..self
        })
    }

    /// The source validation mode of `interface` (URPF).
    #[must_use]
    pub fn source_validation(&self, interface: IfId) -> SourceValidation {
        source_validation_of(self.source_validation, interface)
    }

    /// The per-interface source validation bindings, sorted by interface.
    #[must_use]
    pub const fn source_validation_bindings(&self) -> &'a [SourceValidationBinding] {
        self.source_validation
    }

    /// Returns this snapshot with `rules` and `default` as its input
    /// firewall (INPUT-FW; default: no rules, accept). Rule ids must be
    /// nonzero and unique, and every ingress interface one of this
    /// snapshot's. A snapshot not borrowed from a
    /// [`ValidatedForwardingOwner`] recomputes its authority.
    ///
    /// For tests and benches that borrow tables directly. Production code
    /// sets the policy on the owner
    /// ([`ValidatedForwardingOwner::with_input_firewall`]).
    pub fn with_input_firewall(
        self,
        rules: &'a [crate::InputFirewallRule],
        default: crate::InputFirewallAction,
    ) -> Result<Self, SnapshotError> {
        check_input_firewall(self.interfaces, rules)?;
        let authority = if self.authority & VALIDATED_OWNER_AUTHORITY_BIT == 0 {
            calculate_snapshot_authority(
                self.routes,
                self.interfaces,
                self.neighbors,
                self.local_ipv4,
                self.ipv4_origin,
                self.arp,
                self.source_validation,
                rules,
                default,
            )
        } else {
            self.authority
        };
        Ok(Self {
            input_firewall_rules: rules,
            input_firewall_default: default,
            // The owner's lists (if any) were built from its own rules,
            // not from `rules`: walk these linearly.
            input_firewall_indexed: false,
            arp_to_control: false,
            local_to_control: false,
            ipv6: None,
            ipv6_forwarding_blocked: false,
            kernel_ingress: &[],
            kernel_ingress_bits: &[],
            tunnels: &[],
            overlays: &[],
            srv6: None,
            unreachable: &[],
            pppoe: &[],
            tcp_mss: &[],
            vlans: &[],
            punt: &[],
            now: MonotonicMillis(0),
            vrfs: None,
            authority,
            ..self
        })
    }

    /// The input firewall rules (INPUT-FW), in first-match order.
    #[must_use]
    pub const fn input_firewall_rules(&self) -> &'a [crate::InputFirewallRule] {
        self.input_firewall_rules
    }

    /// The input firewall default action (INPUT-FW).
    #[must_use]
    pub const fn input_firewall_default(&self) -> crate::InputFirewallAction {
        self.input_firewall_default
    }

    pub(crate) const fn authority(&self) -> u64 {
        self.authority
    }

    /// The pointer and length of every table, read from the borrowed
    /// slices themselves (O(1); not stored, which keeps the by-value
    /// snapshot small enough for the index reference, RT-002).
    pub(crate) fn identity(&self) -> [usize; 8] {
        [
            self.routes.as_ptr() as usize,
            self.routes.len(),
            self.interfaces.as_ptr() as usize,
            self.interfaces.len(),
            self.neighbors.as_ptr() as usize,
            self.neighbors.len(),
            self.local_ipv4.as_ptr() as usize,
            self.local_ipv4.len(),
        ]
    }

    pub(crate) const fn publication_nonce(&self) -> u64 {
        if self.authority & VALIDATED_OWNER_AUTHORITY_BIT == 0 {
            0
        } else {
            self.authority
        }
    }

    /// Whether the IPv4 routes of this snapshot and of `other` are the same
    /// routes. Two owners that share their routes, or all but a change,
    /// compare in the time of the change.
    pub(crate) fn ipv4_routes_differ(&self, other: &Self) -> bool {
        match (self.index, other.index) {
            (Some(a), Some(b)) => a.routes() != b.routes(),
            (None, None) => self.routes != other.routes,
            // An owner's routes against a borrowed list: taken as changed.
            _ => true,
        }
    }

    /// Longest-prefix route for `destination` (the owner's route tree;
    /// linear reference without one).
    #[inline]
    pub(crate) fn route_lookup(&self, destination: crate::Ipv4Address) -> Option<Route> {
        match self.index {
            Some(index) => index.route(destination).0,
            None => linear::route(self.routes, destination),
        }
    }

    /// Whether bridge member `member` carries an Ethernet frame of `frame_len`
    /// bytes: what follows the Ethernet header is no longer than the member's MTU.
    /// A bridge can neither fragment a frame nor tell its sender, so one that is
    /// longer is dropped. A VLAN tag the frame itself carries counts as payload.
    /// An overlay is not checked here: what it carries is what fits the link its
    /// outer packet leaves by, checked when the frame is wrapped.
    #[must_use]
    pub fn member_carries(&self, member: IfId, frame_len: usize) -> bool {
        self.interface(member)
            .is_none_or(|interface| frame_len.saturating_sub(14) <= usize::from(interface.mtu))
            || self.overlay(member).is_some()
    }

    /// The interface with `id` (ids are unique after validation).
    #[inline]
    pub(crate) fn interface(&self, id: IfId) -> Option<&'a Interface> {
        match self.index {
            Some(index) => index.interface(id).0.map(|slot| &self.interfaces[slot]),
            None => linear::interface(self.interfaces, id),
        }
    }

    /// The local IPv4 binding of `interface` (at most one per interface).
    #[inline]
    pub(crate) fn local_binding_on(&self, interface: IfId) -> Option<&'a LocalIpv4Binding> {
        match self.index {
            Some(index) => index
                .local_by_interface(interface)
                .0
                .map(|slot| &self.local_ipv4[slot]),
            None => linear::local_by_interface(self.local_ipv4, interface),
        }
    }

    /// The local IPv4 binding owning `address` on any interface (addresses
    /// are unique after validation).
    #[inline]
    pub(crate) fn local_binding_for(
        &self,
        address: crate::Ipv4Address,
    ) -> Option<&'a LocalIpv4Binding> {
        match self.index {
            Some(index) => index
                .local_by_address(address)
                .0
                .map(|slot| &self.local_ipv4[slot]),
            None => linear::local_by_address(self.local_ipv4, address),
        }
    }

    /// Whether `address` is one of the router's own IPv4 addresses.
    #[inline]
    pub(crate) fn is_local_ipv4(&self, address: crate::Ipv4Address) -> bool {
        self.local_binding_for(address).is_some()
    }

    /// Whether an IPv4 packet for `destination` that came in on `ingress` is for
    /// the router: any of its addresses, whichever interface it came in on
    /// (RFC 1812 5.2.3). A NAT public address that came in from another interface
    /// than its own is left to NAT (hairpinning), as when it is not local.
    pub(crate) fn is_ipv4_for_router(
        &self,
        ingress: IfId,
        destination: crate::Ipv4Address,
        nat_public: bool,
    ) -> bool {
        self.is_local_ipv4_on(ingress, destination)
            || (!nat_public && self.is_local_ipv4(destination))
    }

    /// Whether `address` is the local binding of `interface` itself.
    #[inline]
    pub(crate) fn is_local_ipv4_on(&self, interface: IfId, address: crate::Ipv4Address) -> bool {
        self.local_binding_on(interface)
            .is_some_and(|binding| binding.address == address)
    }

    /// The most an IP packet out of `egress` (whose own MTU is `mtu`) may be once
    /// it is wrapped: for a tunnel, also what the IPv6 path to its remote end
    /// carries less the IPv6 header (RFC 2473 6.7); for a PPPoE session, also its
    /// parent's MTU less the PPPoE header (RFC 2516). `self` is the outer snapshot,
    /// whose IPv6 table routes the tunnels.
    pub(crate) fn carried_mtu(&self, egress: IfId, mtu: u16) -> u16 {
        if let Some(tunnel) = crate::tunnel::of(self.tunnels, egress) {
            let below = self
                .ipv6
                .and_then(|fib| fib.next_hop(tunnel.remote))
                .and_then(|(out, _)| {
                    let link = self.interface(out)?.mtu;
                    Some(self.carried_mtu(out, link))
                });
            return match below {
                Some(below) => mtu.min(below.saturating_sub(40)),
                None => mtu,
            };
        }
        if let Some(policy) = self.srv6_policy(egress) {
            let below = self
                .ipv6
                .and_then(|fib| fib.next_hop(policy.first_segment()))
                // Not through a tunnel or another policy (the outer packet is not
                // sent that way), so the MTUs never go round in a loop.
                .filter(|&(out, _)| {
                    self.srv6_policy(out).is_none()
                        && crate::tunnel::of(self.tunnels, out).is_none()
                })
                .and_then(|(out, _)| {
                    let link = self.interface(out)?.mtu;
                    Some(self.carried_mtu(out, link))
                });
            return match below {
                Some(below) => mtu.min(below.saturating_sub(policy.overhead_u16())),
                None => mtu,
            };
        }
        if let Some(session) = crate::pppoe::of(self.pppoe, egress) {
            if let Some(parent) = self.interface(session.parent) {
                return mtu.min(parent.mtu.saturating_sub(8));
            }
        }
        mtu
    }

    /// The SR policy whose interface is `egress` ([`Self::with_srv6`]).
    #[inline]
    pub(crate) fn srv6_policy(&self, egress: IfId) -> Option<&'a crate::Srv6Policy> {
        self.srv6.and_then(|table| table.policy(egress))
    }

    /// For a generated `frame` (Ethernet, IPv4 or IPv6) to the SR policy interface
    /// `egress`: the interface to send it out of and the frame inside the policy's
    /// outer headers. `None` when `egress` is no policy's.
    #[must_use]
    pub fn srv6_frame(
        &self,
        egress: IfId,
        frame: &[u8],
    ) -> Option<Result<(IfId, Vec<u8>), crate::TunnelOriginError>> {
        let policy = self.srv6_policy(egress)?;
        Some(crate::srv6::wrap(policy, self, frame))
    }

    /// Whether frames out of `egress` are wrapped (a tunnel, PPPoE session or SR
    /// policy): it has
    /// no neighbors, and its Ethernet header is replaced when the frame is wrapped.
    #[inline]
    pub(crate) fn wraps_frames(&self, egress: IfId) -> bool {
        crate::tunnel::of(self.tunnels, egress).is_some()
            || crate::pppoe::of(self.pppoe, egress).is_some()
            || self.srv6_policy(egress).is_some()
    }

    /// For a generated IPv4 `frame` (Ethernet) to the tunnel interface `egress`:
    /// the interface to send it out of and the frame inside the tunnel's IPv6.
    /// `None` when `egress` is no tunnel's.
    #[must_use]
    pub fn tunnel_frame(
        &self,
        egress: IfId,
        frame: &[u8],
    ) -> Option<Result<(IfId, Vec<u8>), crate::TunnelOriginError>> {
        crate::tunnel::wrap(self, egress, frame)
    }

    /// For a generated `frame` (Ethernet, IPv4 or IPv6) to the PPPoE session
    /// interface `egress`: the parent to send it out of and the frame in the
    /// session. `None` when `egress` is no session's.
    #[must_use]
    pub fn pppoe_frame(
        &self,
        egress: IfId,
        frame: &[u8],
    ) -> Option<Result<(IfId, Vec<u8>), crate::TunnelOriginError>> {
        crate::pppoe::wrap(self, egress, frame)
    }

    /// The static neighbor for `(interface, target)`.
    #[inline]
    pub(crate) fn static_neighbor(
        &self,
        interface: IfId,
        target: crate::Ipv4Address,
    ) -> Option<&'a Neighbor> {
        match self.index {
            Some(index) => index
                .static_neighbor(interface, target)
                .0
                .map(|slot| &self.neighbors[slot]),
            None => linear::static_neighbor(self.neighbors, interface, target),
        }
    }

    /// Whether `address` is the network or directed-broadcast address of
    /// any connected route out of `interface` (not only the selected one).
    #[inline]
    pub(crate) fn is_connected_boundary(
        &self,
        interface: IfId,
        address: crate::Ipv4Address,
    ) -> bool {
        match self.index {
            Some(index) => index.connected_boundary(interface, address),
            None => linear::connected_boundary(self.routes, interface, address),
        }
    }

    /// Whether some route out of `interface` names `next_hop` as gateway.
    #[inline]
    #[cfg(test)]
    pub(crate) fn is_gateway(&self, interface: IfId, next_hop: crate::Ipv4Address) -> bool {
        match self.index {
            Some(index) => index.gateway(interface, next_hop),
            None => linear::gateway(self.routes, interface, next_hop),
        }
    }

    /// Whether `sender` is on the link of `interface`: inside a direct
    /// (no next hop) route out of it, or a configured gateway out of it.
    /// This set contains every target the router itself may resolve on that
    /// interface (ARP-031).
    #[inline]
    pub(crate) fn sender_on_link(&self, interface: IfId, sender: crate::Ipv4Address) -> bool {
        match self.index {
            Some(index) => index.sender_on_link(interface, sender),
            None => linear::sender_on_link(self.routes, interface, sender),
        }
    }
}

impl ValidatedForwardingOwner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        routes: Box<[Route]>,
        interfaces: Box<[Interface]>,
        neighbors: Box<[Neighbor]>,
        local_ipv4: Box<[LocalIpv4Binding]>,
        ipv4_origin: Ipv4OriginPolicy,
    ) -> Result<Self, ValidatedForwardingOwnerError> {
        ForwardingSnapshot::with_ipv4_origin_policy(
            &routes,
            &interfaces,
            &neighbors,
            &local_ipv4,
            ipv4_origin,
        )
        .map_err(ValidatedForwardingOwnerError::Snapshot)?;
        let index = ForwardingIndex::build(&routes, &interfaces, &neighbors, &local_ipv4);
        Self::around(index, interfaces, neighbors, local_ipv4, ipv4_origin)
    }

    /// The owner of `routes` as they are, shared with whoever else holds
    /// them, and of the other tables. The other tables are validated as
    /// [`Self::new`] does, and every route must leave by one of
    /// `interfaces` (or discard or reject). The work does not grow with the
    /// number of routes.
    pub fn with_routes(
        routes: crate::Ipv4Routes,
        interfaces: Box<[Interface]>,
        neighbors: Box<[Neighbor]>,
        local_ipv4: Box<[LocalIpv4Binding]>,
        ipv4_origin: Ipv4OriginPolicy,
    ) -> Result<Self, ValidatedForwardingOwnerError> {
        ForwardingSnapshot::with_ipv4_origin_policy(
            &[],
            &interfaces,
            &neighbors,
            &local_ipv4,
            ipv4_origin,
        )
        .map_err(ValidatedForwardingOwnerError::Snapshot)?;
        let known = |id: IfId| {
            matches!(id, IfId::DISCARD | IfId::REJECT)
                || interfaces.iter().any(|interface| interface.id == id)
        };
        if !routes.egresses().all(known) {
            return Err(ValidatedForwardingOwnerError::Snapshot(
                SnapshotError::RouteUnknownInterface,
            ));
        }
        let index = ForwardingIndex::with_routes(routes, &interfaces, &neighbors, &local_ipv4);
        Self::around(index, interfaces, neighbors, local_ipv4, ipv4_origin)
    }

    fn around(
        index: ForwardingIndex,
        interfaces: Box<[Interface]>,
        neighbors: Box<[Neighbor]>,
        local_ipv4: Box<[LocalIpv4Binding]>,
        ipv4_origin: Ipv4OriginPolicy,
    ) -> Result<Self, ValidatedForwardingOwnerError> {
        let authority = next_publication_nonce()
            .ok_or(ValidatedForwardingOwnerError::PublicationNonceExhausted)?;
        Ok(Self {
            interfaces,
            neighbors,
            local_ipv4,
            ipv4_origin,
            arp: ArpPolicy::RFC826,
            source_validation: Box::default(),
            input_firewall_rules: Box::default(),
            input_firewall_default: crate::InputFirewallAction::Accept,
            index,
            authority,
        })
    }

    /// Returns this owner with `rules` and `default` as the input firewall
    /// (INPUT-FW) of every snapshot it lends (default: no rules, accept,
    /// the RFC behavior). Rule ids must be nonzero and unique, and every
    /// ingress interface one of this owner's. Cold path, nothing is
    /// reindexed.
    pub fn with_input_firewall(
        mut self,
        rules: Box<[crate::InputFirewallRule]>,
        default: crate::InputFirewallAction,
    ) -> Result<Self, ValidatedForwardingOwnerError> {
        check_input_firewall(&self.interfaces, &rules)
            .map_err(ValidatedForwardingOwnerError::Snapshot)?;
        self.index
            .set_input_firewall(crate::firewall::InputFirewallIndex::build(&rules));
        self.input_firewall_rules = rules;
        self.input_firewall_default = default;
        Ok(self)
    }

    /// The input firewall rules (INPUT-FW), in first-match order.
    #[must_use]
    pub fn input_firewall_rules(&self) -> &[crate::InputFirewallRule] {
        &self.input_firewall_rules
    }

    /// The input firewall default action (INPUT-FW).
    #[must_use]
    pub const fn input_firewall_default(&self) -> crate::InputFirewallAction {
        self.input_firewall_default
    }

    /// Returns this owner with `bindings` as the per-interface source
    /// validation (URPF) of every snapshot it lends. An interface without
    /// a binding is [`SourceValidation::Off`] (RFC 1812 §5.3.8: disabled by
    /// default). Bindings may come in any order and are sorted here; `Off`
    /// bindings are dropped, so an all-off owner allocates nothing and the
    /// packet path pays one branch. Cold path, nothing is reindexed.
    pub fn with_source_validation(
        mut self,
        bindings: &[SourceValidationBinding],
    ) -> Result<Self, ValidatedForwardingOwnerError> {
        check_source_validation(&self.interfaces, bindings)
            .map_err(ValidatedForwardingOwnerError::Snapshot)?;
        let mut sorted: Vec<SourceValidationBinding> = bindings
            .iter()
            .copied()
            .filter(|binding| binding.mode != SourceValidation::Off)
            .collect();
        sorted.sort_by_key(|binding| binding.interface);
        self.source_validation = sorted.into_boxed_slice();
        Ok(self)
    }

    /// The source validation bindings other than off, sorted by interface.
    #[must_use]
    pub fn source_validation(&self) -> &[SourceValidationBinding] {
        &self.source_validation
    }

    /// Returns this owner with `arp` as the ARP receive policy of every
    /// snapshot it lends (default [`ArpPolicy::RFC826`]). The policy is
    /// not a table, so nothing is revalidated or reindexed.
    #[must_use]
    pub fn with_arp_policy(mut self, arp: ArpPolicy) -> Self {
        self.arp = arp;
        self
    }

    /// Borrows a coherent snapshot without validation, hashing, or allocation.
    #[must_use]
    pub fn snapshot(&self) -> ForwardingSnapshot<'_> {
        ForwardingSnapshot {
            // The routes are in the index; the packet path asks it.
            routes: &[],
            interfaces: &self.interfaces,
            neighbors: &self.neighbors,
            local_ipv4: &self.local_ipv4,
            ipv4_origin: self.ipv4_origin,
            arp: self.arp,
            source_validation: &self.source_validation,
            input_firewall_rules: &self.input_firewall_rules,
            input_firewall_default: self.input_firewall_default,
            input_firewall_indexed: true,
            arp_to_control: false,
            local_to_control: false,
            ipv6: None,
            ipv6_forwarding_blocked: false,
            kernel_ingress: &[],
            kernel_ingress_bits: &[],
            tunnels: &[],
            overlays: &[],
            srv6: None,
            unreachable: &[],
            pppoe: &[],
            tcp_mss: &[],
            vlans: &[],
            punt: &[],
            now: MonotonicMillis(0),
            ipv4_via: None,
            vrfs: None,
            index: Some(&self.index),
            authority: self.authority,
        }
    }

    /// Heap bytes of the publication-time lookup indexes, the routes
    /// themselves included (snapshot memory, not runtime storage). At the
    /// config limits the worst shape (4096 non-adjacent direct routes, 4096
    /// neighbors, 256 interfaces with one address each, and 256 input
    /// firewall rules split into the most per-ingress lists, INPUT-FW) is
    /// under 480 KiB. Routes that two owners share are counted in each.
    #[must_use]
    pub fn index_heap_bytes(&self) -> usize {
        self.index.heap_bytes()
    }

    #[must_use]
    pub fn routes(&self) -> &crate::Ipv4Routes {
        self.index.routes()
    }

    #[must_use]
    pub fn interfaces(&self) -> &[Interface] {
        &self.interfaces
    }

    #[must_use]
    pub fn neighbors(&self) -> &[Neighbor] {
        &self.neighbors
    }

    #[must_use]
    pub fn local_ipv4(&self) -> &[LocalIpv4Binding] {
        &self.local_ipv4
    }
}

fn next_publication_nonce() -> Option<u64> {
    use std::sync::atomic::AtomicU64;

    static NEXT_PUBLICATION_NONCE: AtomicU64 = AtomicU64::new(VALIDATED_OWNER_AUTHORITY_BIT | 1);
    next_publication_nonce_from(&NEXT_PUBLICATION_NONCE)
}

fn next_publication_nonce_from(counter: &std::sync::atomic::AtomicU64) -> Option<u64> {
    use std::sync::atomic::Ordering;

    counter
        .fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |current| match current {
                0 => None,
                u64::MAX => Some(0),
                _ => current.checked_add(1),
            },
        )
        .ok()
        .filter(|nonce| *nonce != 0)
}

#[allow(clippy::too_many_arguments)]
fn calculate_snapshot_authority(
    routes: &[Route],
    interfaces: &[Interface],
    neighbors: &[Neighbor],
    local_ipv4: &[LocalIpv4Binding],
    ipv4_origin: Ipv4OriginPolicy,
    arp: ArpPolicy,
    source_validation: &[SourceValidationBinding],
    input_firewall_rules: &[crate::InputFirewallRule],
    input_firewall_default: crate::InputFirewallAction,
) -> u64 {
    fn mix(hash: u64, value: u64) -> u64 {
        (hash ^ value).wrapping_mul(0x0000_0100_0000_01b3)
    }

    let mut hash = 0xcbf2_9ce4_8422_2325;
    for interface in interfaces {
        hash = mix(hash, u64::from(interface.id.0));
        for octet in interface.mac.0 {
            hash = mix(hash, u64::from(octet));
        }
        // Mixed only when non-default so existing publications keep their
        // authority values.
        if interface.mtu != crate::ETHERNET_DEFAULT_MTU {
            hash = mix(hash, 0x1_0000 | u64::from(interface.mtu));
        }
    }
    hash = mix(hash, 0xff);
    for binding in local_ipv4 {
        hash = mix(hash, u64::from(binding.interface.0));
        hash = mix(
            hash,
            u64::from(u32::from_be_bytes(binding.address.octets())),
        );
    }
    hash = mix(hash, 0xfe);
    for route in routes {
        hash = mix(hash, u64::from(u32::from_be_bytes(route.prefix().octets())));
        hash = mix(hash, u64::from(route.prefix_len()));
        hash = mix(hash, u64::from(route.egress().0));
        hash = mix(
            hash,
            route.next_hop().map_or(u64::MAX, |next| {
                u64::from(u32::from_be_bytes(next.octets()))
            }),
        );
    }
    hash = mix(hash, 0xfd);
    for neighbor in neighbors {
        hash = mix(hash, u64::from(neighbor.interface.0));
        hash = mix(
            hash,
            u64::from(u32::from_be_bytes(neighbor.target.octets())),
        );
        for octet in neighbor.mac.0 {
            hash = mix(hash, u64::from(octet));
        }
    }
    hash = mix(hash, u64::from(ipv4_origin.default_ttl()));
    // Mixed only when non-default so existing publications keep their
    // authority values.
    if !ipv4_origin.echo_reply() {
        hash = mix(hash, 0xec);
    }
    if arp.require_on_link_sender() {
        hash = mix(hash, 0xa7);
    }
    // Empty (every interface off) mixes nothing, so existing publications
    // keep their authority values.
    for binding in source_validation {
        hash = mix(hash, 0x5f_0000 | u64::from(binding.interface.0));
        hash = mix(hash, binding.mode as u64);
    }
    // No rules and accept (the default) mix nothing, so existing
    // publications keep their authority values.
    if input_firewall_default == crate::InputFirewallAction::Deny {
        hash = mix(hash, 0x1f_0000);
    }
    for rule in input_firewall_rules {
        let prefix = |prefix: crate::FirewallIpv4Prefix| {
            u64::from(u32::from_be_bytes(prefix.address().octets())) << 8
                | u64::from(prefix.prefix_len())
        };
        hash = mix(hash, 0x1e_0000_0000 | u64::from(rule.id().0));
        hash = mix(
            hash,
            match rule.ingress() {
                crate::FirewallInterface::Any => u64::MAX,
                crate::FirewallInterface::Interface(id) => u64::from(id.0),
            },
        );
        hash = mix(hash, prefix(rule.source()));
        hash = mix(hash, prefix(rule.destination()));
        let ports = |range: crate::FirewallPortRange| {
            u64::from(range.first()) << 16 | u64::from(range.last())
        };
        hash = mix(
            hash,
            match rule.protocol() {
                crate::InputFirewallProtocol::Any => u64::MAX,
                crate::InputFirewallProtocol::Icmp { icmp_type } => {
                    1 << 40 | icmp_type.map_or(0x100, u64::from)
                }
                crate::InputFirewallProtocol::Tcp { destination_ports } => {
                    6 << 40 | ports(destination_ports)
                }
                crate::InputFirewallProtocol::Udp { destination_ports } => {
                    17 << 40 | ports(destination_ports)
                }
            },
        );
        hash = mix(hash, rule.action() as u64);
    }
    hash & !VALIDATED_OWNER_AUTHORITY_BIT
}

/// Every input firewall rule has a nonzero unique id and a known ingress
/// interface (INPUT-FW).
fn check_input_firewall(
    interfaces: &[Interface],
    rules: &[crate::InputFirewallRule],
) -> Result<(), SnapshotError> {
    crate::firewall::check_input_firewall_rules(rules, |id| {
        interfaces.iter().any(|interface| interface.id == id)
    })
    .map_err(SnapshotError::InputFirewall)
}

/// Every binding names a known interface, at most once (URPF).
fn check_source_validation(
    interfaces: &[Interface],
    bindings: &[SourceValidationBinding],
) -> Result<(), SnapshotError> {
    for (index, binding) in bindings.iter().enumerate() {
        if !interfaces
            .iter()
            .any(|interface| interface.id == binding.interface)
        {
            return Err(SnapshotError::SourceValidationUnknownInterface);
        }
        if bindings[..index]
            .iter()
            .any(|candidate| candidate.interface == binding.interface)
        {
            return Err(SnapshotError::DuplicateSourceValidation);
        }
    }
    Ok(())
}

/// The mode of `interface` in sorted `bindings`; off without a binding.
/// One branch when every interface is off, else a binary search over the
/// interfaces that validate (at most 256).
#[inline]
fn source_validation_of(bindings: &[SourceValidationBinding], interface: IfId) -> SourceValidation {
    if bindings.is_empty() {
        return SourceValidation::Off;
    }
    bindings
        .binary_search_by_key(&interface, |binding| binding.interface)
        .map_or(SourceValidation::Off, |index| bindings[index].mode)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Nat44Icmpv4Disposition {
    /// An external-realm error translated toward the inside endpoint
    /// `internal_address:internal_port` (RFC 5508 REQ-4).
    Translated {
        quoted_protocol: u8,
        internal_address: crate::Ipv4Address,
        internal_port: u16,
    },
    /// A private-realm error about a packet the inside endpoint
    /// `internal_address:internal_port` received, translated toward the
    /// external realm with that endpoint's `public_port` (RFC 5508 REQ-5).
    TranslatedFromInside {
        quoted_protocol: u8,
        internal_address: crate::Ipv4Address,
        internal_port: u16,
        public_port: u16,
    },
    /// A hairpinned error translated back to the hairpin sender
    /// `internal_address:internal_port` (RFC 5508 REQ-7).
    TranslatedHairpin {
        quoted_protocol: u8,
        internal_address: crate::Ipv4Address,
        internal_port: u16,
    },
    Rejected {
        reason: DropReason,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TraceEvent {
    Ipv4Validated {
        ingress: IfId,
        destination: crate::Ipv4Address,
    },
    Icmpv4EchoRequestValidated {
        ingress: IfId,
        source: crate::Ipv4Address,
        destination: crate::Ipv4Address,
    },
    Icmpv4TimeExceededDisposition {
        ingress: IfId,
        disposition: Icmpv4ErrorDisposition,
    },
    Icmpv4DestinationUnreachableDisposition {
        ingress: IfId,
        disposition: Icmpv4ErrorDisposition,
    },
    /// The disposition of the Fragmentation Needed error (Type 3, Code 4)
    /// about a DF datagram longer than its egress MTU (MTU1).
    Icmpv4FragmentationNeededDisposition {
        ingress: IfId,
        disposition: Icmpv4ErrorDisposition,
    },
    /// The disposition of a Parameter Problem error (Type 12) about a
    /// datagram whose IPv4 header the router cannot process (ICMP-ERR).
    Icmpv4ParameterProblemDisposition {
        ingress: IfId,
        disposition: Icmpv4ErrorDisposition,
    },
    /// The disposition of a Redirect for Host (Type 5, Code 1) about a
    /// datagram forwarded back out of its ingress interface toward a next
    /// hop on its source's subnet (ICMP-REDIRECT). The datagram itself is
    /// forwarded either way.
    Icmpv4RedirectDisposition {
        ingress: IfId,
        disposition: Icmpv4ErrorDisposition,
    },
    ArpRequestValidated {
        ingress: IfId,
        sender_protocol: crate::Ipv4Address,
        target_protocol: crate::Ipv4Address,
    },
    ArpReplyValidated {
        ingress: IfId,
        sender_protocol: crate::Ipv4Address,
        target_protocol: crate::Ipv4Address,
    },
    ArpControl {
        ingress: IfId,
        disposition: ControlDisposition,
    },
    /// A valid ARP packet consumed for the control side
    /// ([`ForwardingSnapshot::with_arp_to_control`]).
    ArpToControl {
        ingress: IfId,
        opcode: ArpOpcode,
        sender_hardware: crate::MacAddress,
        sender_protocol: crate::Ipv4Address,
        target_protocol: crate::Ipv4Address,
    },
    Routed {
        egress: IfId,
        neighbor_target: crate::Ipv4Address,
    },
    /// An IPv6 packet goes to the neighbor `next_hop` out of `egress`.
    Ipv6Routed {
        egress: IfId,
        next_hop: [u8; 16],
    },
    /// A forwarded packet's next hop is not in the neighbor table and there
    /// is no resolution runtime; the packet is dropped as
    /// [`DropReason::NeighborUnresolved`] and the caller may ask the control
    /// side to resolve `target`.
    NeighborMissing {
        egress: IfId,
        target: crate::Ipv4Address,
    },
    /// The packet was handed to the backend, not necessarily accepted by TX.
    TxRequested {
        egress: IfId,
    },
    ArpReplyRequested {
        egress: IfId,
        target_protocol: crate::Ipv4Address,
    },
    Icmpv4EchoReplyRequested {
        egress: IfId,
        source: crate::Ipv4Address,
        destination: crate::Ipv4Address,
    },
    Nat44Udp {
        ingress: IfId,
        disposition: Nat44UdpDisposition,
    },
    Nat44Tcp {
        ingress: IfId,
        disposition: Nat44TcpDisposition,
    },
    Nat44Icmpv4 {
        ingress: IfId,
        disposition: Nat44Icmpv4Disposition,
    },
    /// ICMP query translation (Echo, Timestamp; RFC 5508 §3, N5).
    Nat44Icmp {
        ingress: IfId,
        disposition: Nat44IcmpDisposition,
    },
    /// An unsolicited inbound TCP SYN was offered to the hold table, or a
    /// matured hold was resolved (RFC 5382 REQ-4).
    Nat44TcpUnsolicitedSyn {
        disposition: Nat44TcpUnsolicitedSynDisposition,
    },
    /// A packet (of `bytes` bytes from its IPv6 header) was handled by the router's
    /// SRv6 SID at `index` of its [`crate::Srv6Table`] ([`crate::Srv6Table::sids`]):
    /// RFC 8986 section 6's counters. Each SID a packet goes through counts it.
    Srv6Sid {
        index: u16,
        bytes: u32,
    },
    Dropped {
        ingress: IfId,
        reason: DropReason,
    },
    /// An IPv6 Neighbor Discovery message went to the control queue.
    Ipv6ToControl {
        ingress: IfId,
    },
    /// An IPv6 packet's next hop is not in the IPv6 neighbor table.
    Ipv6NeighborMissing {
        egress: IfId,
        target: [u8; 16],
    },
    Consumed {
        ingress: IfId,
        reason: ConsumeReason,
        disposition: ControlDisposition,
    },
    Ipv4LocalConsumed {
        ingress: IfId,
        reason: ConsumeReason,
    },
    /// A DF-clear datagram above the egress MTU was staged for
    /// fragmentation into `fragments` fragments toward `egress`; the
    /// received frame was consumed as `reason`
    /// ([`ConsumeReason::Ipv4Fragmented`]).
    Ipv4FragmentationQueued {
        ingress: IfId,
        egress: IfId,
        fragments: u16,
        reason: ConsumeReason,
    },
    /// A later fragment that arrived before its first fragment was held in
    /// the fragment association table; the received frame was consumed as
    /// `reason` ([`ConsumeReason::Ipv4FragmentHeld`], NAT-FRAG).
    Ipv4FragmentHeld {
        ingress: IfId,
        reason: ConsumeReason,
    },
    /// A received IPv4 datagram failed the source validation `mode` of its
    /// ingress interface (URPF) and is dropped as
    /// [`DropReason::Ipv4SourceValidationFailed`], without any ICMP error.
    Ipv4SourceValidationFailed {
        ingress: IfId,
        source: crate::Ipv4Address,
        mode: SourceValidation,
    },
    /// A datagram addressed to the router was denied by the input firewall
    /// (INPUT-FW): by the rule `rule`, or by the `deny` default when
    /// `None`. Dropped as [`DropReason::Ipv4InputFirewallRuleDenied`] or
    /// [`DropReason::Ipv4InputFirewallDefaultDenied`], without any ICMP
    /// error. Also emitted for a truncated datagram the input policy
    /// denies: its Parameter Problem is suppressed and its drop stays
    /// `IPV4_TOTAL_LENGTH_EXCEEDS_PACKET`.
    Ipv4InputFirewallDenied {
        ingress: IfId,
        source: crate::Ipv4Address,
        rule: Option<crate::FirewallRuleId>,
        /// Whether the transport selector (ICMP type, destination port)
        /// was read. `false` for a later fragment, a truncated datagram, a
        /// short transport header, or a protocol without one: a `rule`
        /// then needed no transport header or matched fail closed.
        transport_header: bool,
    },
    BatchCompleted {
        tx_accepted: usize,
        tx_rejected: usize,
    },
}

/// A trace sink must not panic. A panic is a contract violation; RAII still
/// recycles an outstanding lease, but tracing must never disrupt forwarding.
pub trait TraceSink {
    fn record(&mut self, event: TraceEvent);
}

#[derive(Default)]
pub struct NoTrace;

impl TraceSink for NoTrace {
    #[inline]
    fn record(&mut self, _event: TraceEvent) {}
}

#[derive(Debug, Eq, PartialEq)]
pub struct BatchReport<E> {
    /// RX slots leased from the backend and terminally handled by the core.
    pub received: usize,
    /// Packets requested for TX; this does not mean backend or wire acceptance.
    pub tx_requested: usize,
    /// RX slots completed with a forwarding [`DropReason`].
    pub dropped: usize,
    /// RX slots completed with a typed [`ConsumeReason`].
    pub consumed: usize,
    /// Backend completion for the same batch.
    pub completion: BatchCompletion<E>,
}

impl<E> BatchReport<E> {
    /// Returns whether core terminal outcomes and backend accounting agree.
    ///
    /// A valid report satisfies all of the following:
    ///
    /// - every received slot is requested for TX, dropped, or consumed;
    /// - the core and backend report the same number of TX requests;
    /// - backend `recycled` is exactly core drops plus consumes; and
    /// - [`BatchCompletion::invariants_hold`] is true.
    ///
    /// A returned report cannot contain an abandoned lease: abandonment is
    /// the RAII fallback for an interrupted packet path, while normal
    /// forwarding explicitly drops or consumes every non-TX packet.
    #[must_use]
    pub const fn invariants_hold(&self) -> bool {
        let Some(core_terminal) = self.tx_requested.checked_add(self.dropped) else {
            return false;
        };
        let Some(core_terminal) = core_terminal.checked_add(self.consumed) else {
            return false;
        };
        let Some(core_recycled) = self.dropped.checked_add(self.consumed) else {
            return false;
        };
        core_terminal == self.received
            && self.tx_requested == self.completion.tx_requested
            && core_recycled == self.completion.recycled
            && self.completion.invariants_hold()
    }
}

#[derive(Clone, Copy)]
struct Ipv4RewriteDecision {
    egress: IfId,
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
    ttl_offset: usize,
    checksum_offset: usize,
    checksum_end: usize,
    old_ttl_protocol: u16,
    new_ttl_protocol: u16,
    old_checksum: u16,
}

#[derive(Clone, Copy)]
struct ArpReplyDecision {
    egress: IfId,
    local_mac: [u8; 6],
    requester_mac: [u8; 6],
    requester_protocol: [u8; 4],
    local_protocol: [u8; 4],
}

#[derive(Clone, Copy)]
struct Icmpv4EchoReplyDecision {
    egress: IfId,
    local_mac: [u8; 6],
    requester_mac: [u8; 6],
    local_ip: [u8; 4],
    requester_ip: [u8; 4],
    ipv4_checksum: u16,
    icmp_checksum: u16,
    reply_ttl: u8,
    icmp_offset: usize,
    icmp_end: usize,
}

#[derive(Clone, Copy)]
enum Nat44UdpTransition {
    Outbound(Nat44UdpOutboundPlan),
    Inbound(Nat44UdpInboundPlan),
    /// Inbound half of a hairpinned packet; its outbound half has committed.
    Hairpin(Nat44UdpInboundPlan),
}

#[derive(Clone, Copy)]
enum Nat44TcpTransition {
    Outbound(Nat44TcpOutboundPlan),
    Inbound(Nat44TcpInboundPlan),
    /// Inbound half of a hairpinned segment; its outbound half has committed.
    Hairpin(Nat44TcpInboundPlan),
}

#[derive(Clone, Copy)]
struct Nat44UdpRewriteDecision {
    forwarding: Ipv4RewriteDecision,
    address_offset: usize,
    address_end: usize,
    new_address: [u8; 4],
    port_offset: usize,
    port_end: usize,
    new_port: u16,
    udp_checksum_offset: usize,
    udp_checksum_end: usize,
    ipv4_checksum: u16,
    udp_checksum: u16,
    transition: Nat44UdpTransition,
    disposition: Nat44UdpDisposition,
    hairpin_destination: Option<Nat44HairpinDestinationRewrite>,
}

#[derive(Clone, Copy)]
struct Nat44TcpRewriteDecision {
    forwarding: Ipv4RewriteDecision,
    address_offset: usize,
    address_end: usize,
    new_address: [u8; 4],
    port_offset: usize,
    port_end: usize,
    new_port: u16,
    tcp_checksum_offset: usize,
    tcp_checksum_end: usize,
    ipv4_checksum: u16,
    tcp_checksum: u16,
    transition: Nat44TcpTransition,
    disposition: Nat44TcpDisposition,
    hairpin_destination: Option<Nat44HairpinDestinationRewrite>,
}

/// In-place rewrite of a translated ICMPv4 error. The outer addresses are
/// 8 bytes from `outer_source_offset`, the quoted addresses 8 bytes from
/// `inner_source_offset`, and the quoted ports 4 bytes from
/// `inner_port_offset`; unchanged fields are written back with their
/// received value.
#[derive(Clone, Copy)]
struct Nat44Icmpv4RewriteDecision {
    egress: IfId,
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
    outer_ttl_offset: usize,
    outer_ttl: u8,
    outer_checksum_offset: usize,
    outer_source_offset: usize,
    inner_checksum_offset: usize,
    inner_source_offset: usize,
    inner_port_offset: usize,
    transport_checksum_offset: Option<usize>,
    icmp_checksum_offset: usize,
    outer_source: [u8; 4],
    outer_destination: [u8; 4],
    inner_source: [u8; 4],
    inner_destination: [u8; 4],
    inner_source_port: u16,
    inner_destination_port: u16,
    /// A quoted ICMP query (N5): only the 2-byte identifier at
    /// `inner_port_offset` is written (`inner_source_port`).
    inner_identifier_only: bool,
    outer_checksum: u16,
    inner_checksum: u16,
    transport_checksum: Option<u16>,
    icmp_checksum: u16,
    disposition: Nat44Icmpv4Disposition,
}

/// What core did with an ARP packet it consumed (without an ARP runtime it learns
/// nothing: neighd does).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlDisposition {
    /// Not about a static neighbor; left to the control side.
    Ignored,
    /// About a static neighbor, which core keeps as it is.
    StaticPreserved,
}

#[derive(Clone, Copy)]
enum PacketDecision {
    Ipv4(Ipv4RewriteDecision),
    Nat44Udp(Nat44UdpRewriteDecision),
    Nat44Tcp(Nat44TcpRewriteDecision),
    Nat44Icmpv4(Nat44Icmpv4RewriteDecision),
    Nat44Icmp(Nat44IcmpRewriteDecision),
    ArpReply(ArpReplyDecision),
    Icmpv4EchoReply(Icmpv4EchoReplyDecision),
    /// A later fragment that follows its first fragment's forwarding
    /// (NAT-FRAG).
    FragmentFollow(FragmentFollowDecision),
    ConsumeArp(ControlDisposition),
    ConsumeIpv4Local,
    /// A later fragment held until its first fragment decides (NAT-FRAG).
    ConsumeFragmentHeld,
}

/// A later fragment rewritten with its first fragment's template.
#[derive(Clone, Copy)]
struct FragmentFollowDecision {
    entry: u32,
    template: Ipv4FragmentTemplate,
}

#[derive(Clone, Copy)]
struct PlannedPacket {
    decision: PacketDecision,
    firewall: Option<FirewallPlan>,
    /// Fragments of a datagram staged for fragmentation; the received
    /// frame is consumed instead of committed.
    fragments: Option<u16>,
}

impl PacketDecision {
    fn egress(self) -> IfId {
        match self {
            Self::Ipv4(decision) => decision.egress,
            Self::Nat44Udp(decision) => decision.forwarding.egress,
            Self::Nat44Tcp(decision) => decision.forwarding.egress,
            Self::Nat44Icmpv4(decision) => decision.egress,
            Self::Nat44Icmp(decision) => decision.forwarding.egress,
            Self::ArpReply(decision) => decision.egress,
            Self::Icmpv4EchoReply(decision) => decision.egress,
            Self::FragmentFollow(decision) => decision.template.egress,
            Self::ConsumeArp(_) | Self::ConsumeIpv4Local | Self::ConsumeFragmentHeld => {
                unreachable!("consumed controls have no egress")
            }
        }
    }
}

/// Whether `frame` is the router's own traffic on a NAT's public address, which NAT
/// leaves alone: an unfragmented IPv4 UDP or TCP packet to the public address on a
/// port outside that NAT's pool, or an ICMPv4 error to it quoting such a packet
/// that the router sent (from the public address, from a port outside the pool).
/// A port of a static mapping (`udp_statics`, `tcp_statics`) is NAT's wherever it is.
fn outside_nat_pool(
    frame: &[u8],
    udp: Option<&Nat44UdpConfig>,
    tcp: Option<&Nat44TcpConfig>,
    udp_statics: Option<&crate::Nat44StaticMappings>,
    tcp_statics: Option<&crate::Nat44StaticMappings>,
) -> bool {
    const IP: usize = crate::ETHERNET_HEADER_LEN;
    if packet::read_u16(frame, 12) != Some(crate::IPV4_ETHERTYPE) || frame.len() < IP + 20 {
        return false;
    }
    let header = usize::from(frame[IP] & 0x0f) * 4;
    let unfragmented = packet::read_u16(frame, IP + 6).is_some_and(|flags| flags & 0x3fff == 0);
    if !unfragmented || header < 20 {
        return false;
    }
    // The router's address, protocol and port of the packet NAT would look at.
    let (address, protocol, port) = match frame[IP + 9] {
        protocol @ (6 | 17) => (IP + 16, protocol, packet::read_u16(frame, IP + header + 2)),
        1 => {
            // Destination Unreachable, Time Exceeded and Parameter Problem quote
            // the packet that caused them: the router's own when it came from the
            // public address.
            let icmp = IP + header;
            if !matches!(frame.get(icmp), Some(3 | 11 | 12)) {
                return false;
            }
            let quoted = icmp + 8;
            let Some(&first) = frame.get(quoted) else {
                return false;
            };
            let quoted_header = usize::from(first & 0x0f) * 4;
            if first >> 4 != 4 || quoted_header < 20 || frame.len() < quoted + 20 {
                return false;
            }
            let destination = &frame[IP + 16..IP + 20];
            if &frame[quoted + 12..quoted + 16] != destination {
                return false;
            }
            (
                quoted + 12,
                frame[quoted + 9],
                packet::read_u16(frame, quoted + quoted_header),
            )
        }
        _ => return false,
    };
    let Some(port) = port else {
        return false;
    };
    let ours = |public: crate::Ipv4Address, ports: crate::PortSet| {
        frame.get(address..address + 4) == Some(&public.octets()[..])
            && frame[IP + 16..IP + 20] == public.octets()
            && !ports.contains(port)
    };
    match protocol {
        17 => {
            udp.is_some_and(|c| ours(c.public_address(), c.ports()))
                && !udp_statics.is_some_and(|statics| statics.reserves(port))
        }
        6 => {
            tcp.is_some_and(|c| ours(c.public_address(), c.ports()))
                && !tcp_statics.is_some_and(|statics| statics.reserves(port))
        }
        _ => false,
    }
}

/// Forwards every packet offered by one fresh backend batch.
///
/// # Fresh-batch precondition
///
/// `batch` must be passed directly from [`crate::PacketIo::receive`]:
/// [`PacketBatch::next_packet`] must not have been called and no lifecycle
/// completion or accounting may predate this invocation. [`BatchCompletion`]
/// reports whole-batch totals, so these forwarding APIs deliberately do not
/// accept partially processed or pre-accounted batches.
pub fn forward_batch<B, T>(
    batch: B,
    snapshot: &ForwardingSnapshot<'_>,
    trace: &mut T,
) -> BatchReport<B::Error>
where
    B: PacketBatch,
    T: TraceSink,
{
    forward_batch_inner(
        batch, snapshot, None, None, None, None, None, None, None, None, None, None, None, trace,
    )
}

/// Like [`forward_batch`], and copies the IPv6 Neighbor Discovery messages the
/// snapshot's IPv6 tables send to the control side into `control`
/// ([`ForwardingSnapshot::with_ipv6`]). The caller empties `control` between batches.
///
/// With `icmpv4_errors`, the eligible ICMPv4 errors (Time Exceeded, Destination
/// Unreachable, Fragmentation Needed) are queued there; the caller sends them after
/// this returns ([`crate::execute_one_icmpv4_error`]).
pub fn forward_batch_with_control<B, T>(
    batch: B,
    snapshot: &ForwardingSnapshot<'_>,
    control: &mut crate::ControlQueue,
    services: Services<'_, '_, '_>,
    trace: &mut T,
) -> BatchReport<B::Error>
where
    B: PacketBatch,
    T: TraceSink,
{
    let now = snapshot.now;
    let (udp_config, udp) = services
        .nat44_udp
        .map_or((None, None), |(c, r)| (Some(c), Some(r)));
    let (tcp_config, tcp) = services
        .nat44_tcp
        .map_or((None, None), |(c, r)| (Some(c), Some(r)));
    let (icmp_config, icmp) = services
        .nat44_icmp
        .map_or((None, None), |(c, r)| (Some(c), Some(r)));
    let (firewall_config, firewall) = services
        .firewall
        .map_or((None, None), |(c, r)| (Some(c), Some(r)));
    forward_batch_tracked(
        batch,
        snapshot,
        services.icmpv4_errors.map(|runtime| (runtime, now)),
        udp_config,
        udp,
        tcp_config,
        tcp,
        icmp_config,
        icmp,
        firewall_config,
        firewall,
        services.firewall_audit,
        services.fragmentation,
        services.fragment_tracking,
        Some(control),
        services.bridges,
        trace,
    )
}

/// The stateful services [`forward_batch_with_control`] runs with each packet. Each
/// is optional; a NAT or firewall runtime comes with the configuration it was made
/// for. Their clock is the snapshot's ([`ForwardingSnapshot::with_now`]).
#[derive(Default)]
pub struct Services<'s, 'c, 'r> {
    pub icmpv4_errors: Option<&'s mut Icmpv4ErrorRuntime<'r>>,
    pub nat44_udp: Option<(&'s Nat44UdpConfig, &'s mut Nat44UdpRuntime<'r>)>,
    pub nat44_tcp: Option<(&'s Nat44TcpConfig, &'s mut Nat44TcpRuntime<'r>)>,
    pub nat44_icmp: Option<(&'s Nat44IcmpConfig, &'s mut Nat44IcmpRuntime<'r>)>,
    pub firewall: Option<(&'s FirewallConfig<'c>, &'s mut FirewallRuntime<'r>)>,
    /// Cuts datagrams longer than the egress MTU that may be fragmented (RFC 791);
    /// without it they are dropped. Its fragments are sent with
    /// [`crate::execute_one_ipv4_fragmentation`] after the batch.
    pub fragmentation: Option<&'s mut Ipv4FragmentationRuntime<'r>>,
    /// Associates the fragments of a datagram with its first fragment, so NAT
    /// and the firewall treat them as it (NAT-FRAG); without it NAT drops them.
    pub fragment_tracking: Option<&'s mut Ipv4FragmentTracker<'r>>,
    /// Records the firewall's decisions.
    pub firewall_audit: Option<&'s mut FirewallAuditBuffer<'r>>,
    /// Relays the frames of bridge members and sends what leaves an IRB to its
    /// members (`docs/design/overlay.md`); flooded frames are copied out into it,
    /// for the caller to send after the batch.
    pub bridges: Option<&'s mut crate::Bridges>,
}

#[allow(clippy::too_many_arguments)]
fn forward_batch_inner<B, T>(
    batch: B,
    snapshot: &ForwardingSnapshot<'_>,
    icmpv4_errors: Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_udp: Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_tcp: Option<&mut Nat44TcpRuntime<'_>>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
    nat44_icmp: Option<&mut Nat44IcmpRuntime<'_>>,
    firewall_config: Option<&FirewallConfig<'_>>,
    firewall: Option<&mut FirewallRuntime<'_>>,
    firewall_audit: Option<&mut FirewallAuditBuffer<'_>>,
    fragmentation: Option<&mut Ipv4FragmentationRuntime<'_>>,
    trace: &mut T,
) -> BatchReport<B::Error>
where
    B: PacketBatch,
    T: TraceSink,
{
    forward_batch_tracked(
        batch,
        snapshot,
        icmpv4_errors,
        nat44_udp_config,
        nat44_udp,
        nat44_tcp_config,
        nat44_tcp,
        nat44_icmp_config,
        nat44_icmp,
        firewall_config,
        firewall,
        firewall_audit,
        fragmentation,
        None,
        None,
        None,
        trace,
    )
}

/// Records the source and mode of a URPF drop. Cold: only a failing
/// datagram reads its source again.
#[cold]
#[inline(never)]
fn trace_source_validation_failure<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    trace: &mut T,
) {
    let offset = packet::ETHERNET_HEADER_LEN + 12;
    if let Some(&[a, b, c, d]) = frame.get(offset..offset + 4) {
        trace.record(TraceEvent::Ipv4SourceValidationFailed {
            ingress,
            source: crate::Ipv4Address::from_octets([a, b, c, d]),
            mode: snapshot.source_validation(ingress),
        });
    }
}

/// How a packet's lease ended before routing.
#[derive(Debug)]
enum Ended {
    Transmitted,
    Consumed,
    Dropped,
}

/// The bridge stage of a received frame (see [`crate::Bridges`]): the packet back
/// when it goes on to routing (not a member's, or one for the bridge's own
/// interface), or how its lease ended. `all_vrfs` is the outer snapshot.
fn bridge_stage<S: crate::PacketSlot, T: TraceSink>(
    mut packet: crate::PacketLease<S>,
    bridges: &mut crate::Bridges,
    all_vrfs: &ForwardingSnapshot<'_>,
    vtep: Option<std::net::IpAddr>,
    trace: &mut T,
) -> Result<crate::PacketLease<S>, Ended> {
    let ingress = packet.ingress();
    let reason = match bridges.receive(&mut packet, vtep, all_vrfs.now.0) {
        crate::bridge::Received::Pass => return Ok(packet),
        crate::bridge::Received::Forward(member, _)
            if !all_vrfs.member_carries(member, packet.bytes_mut().len()) =>
        {
            DropReason::BridgeMemberMtuExceeded
        }
        crate::bridge::Received::Forward(member, to) => {
            let irb = |id: IfId| bridges.irb_of(id).is_some();
            match crate::overlay::transmit_member(&mut packet, member, to, all_vrfs, irb, trace) {
                Ok(port) => {
                    packet.commit(port);
                    return Err(Ended::Transmitted);
                }
                Err(reason) => reason,
            }
        }
        crate::bridge::Received::Consumed => {
            packet.consume(crate::ConsumeReason::BridgeFlooded);
            return Err(Ended::Consumed);
        }
        crate::bridge::Received::Dropped => DropReason::BridgeDropped,
    };
    packet.recycle(reason);
    trace.record(TraceEvent::Dropped { ingress, reason });
    Err(Ended::Dropped)
}

#[allow(clippy::too_many_arguments)]
fn forward_batch_tracked<B, T>(
    mut batch: B,
    snapshot: &ForwardingSnapshot<'_>,
    mut icmpv4_errors: Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    mut nat44_udp_config: Option<&Nat44UdpConfig>,
    mut nat44_udp: Option<&mut Nat44UdpRuntime<'_>>,
    mut nat44_tcp_config: Option<&Nat44TcpConfig>,
    mut nat44_tcp: Option<&mut Nat44TcpRuntime<'_>>,
    mut nat44_icmp_config: Option<&Nat44IcmpConfig>,
    mut nat44_icmp: Option<&mut Nat44IcmpRuntime<'_>>,
    mut firewall_config: Option<&FirewallConfig<'_>>,
    mut firewall: Option<&mut FirewallRuntime<'_>>,
    mut firewall_audit: Option<&mut FirewallAuditBuffer<'_>>,
    mut fragmentation: Option<&mut Ipv4FragmentationRuntime<'_>>,
    mut fragment_tracking: Option<&mut Ipv4FragmentTracker<'_>>,
    mut control: Option<&mut crate::ControlQueue>,
    mut bridges: Option<&mut crate::Bridges>,
    trace: &mut T,
) -> BatchReport<B::Error>
where
    B: PacketBatch,
    T: TraceSink,
{
    let mut received = 0;
    let mut tx_requested = 0;
    let mut dropped = 0;
    let mut consumed = 0;
    let all_vrfs = snapshot;
    let vlans = all_vrfs.vlans;
    // A plain IPv4 forward goes the short way (`plain_ipv4`), with the
    // forward firewall or with NAT, not with both.
    let plain = plain_ipv4::enabled()
        && (firewall_config.is_none()
            || (nat44_udp_config.is_none()
                && nat44_tcp_config.is_none()
                && nat44_icmp_config.is_none()));
    while let Some(mut packet) = batch.next_packet() {
        received += 1;
        if !vlans.is_empty() {
            if let Err(reason) = crate::vlan::receive(&mut packet, vlans) {
                let ingress = packet.ingress();
                packet.recycle(reason);
                dropped += 1;
                trace.record(TraceEvent::Dropped { ingress, reason });
                continue;
            }
        }
        // A bridge member's frame is relayed here, unless it is for the bridge's own
        // interface (its ingress is then the IRB). An overlay's outer packet is
        // unwrapped, and its frame relayed as received on the overlay.
        if let Some(bridges) = bridges.as_deref_mut().filter(|b| !b.is_empty()) {
            let mut stage = bridge_stage(packet, bridges, all_vrfs, None, trace);
            if let Ok(passed) = stage.as_mut() {
                match crate::overlay::receive(passed, all_vrfs) {
                    Ok(crate::overlay::Received::NotOverlay) => {}
                    Ok(crate::overlay::Received::Unwrapped { vtep }) => {
                        let member = passed.ingress();
                        let unwrapped = stage.expect("passed the bridge stage");
                        stage = bridge_stage(unwrapped, bridges, all_vrfs, vtep, trace).and_then(
                            |packet| {
                                // An overlay in no bridge: its frame goes nowhere.
                                if packet.ingress() == member {
                                    let reason = DropReason::BridgeDropped;
                                    packet.recycle(reason);
                                    trace.record(TraceEvent::Dropped {
                                        ingress: member,
                                        reason,
                                    });
                                    return Err(Ended::Dropped);
                                }
                                Ok(packet)
                            },
                        );
                    }
                    Err(reason) => {
                        let packet = stage.expect("passed the bridge stage");
                        let ingress = packet.ingress();
                        packet.recycle(reason);
                        trace.record(TraceEvent::Dropped { ingress, reason });
                        stage = Err(Ended::Dropped);
                    }
                }
            }
            packet = match stage {
                Ok(packet) => packet,
                Err(Ended::Transmitted) => {
                    tx_requested += 1;
                    continue;
                }
                Err(Ended::Consumed) => {
                    consumed += 1;
                    continue;
                }
                Err(Ended::Dropped) => {
                    dropped += 1;
                    continue;
                }
            };
        }
        // Frames for the control side go before the sessions and the routes see
        // them.
        if !all_vrfs.punt.is_empty() {
            let ingress = packet.ingress();
            if let Some(class) = crate::punt::select(packet.bytes_mut(), ingress, all_vrfs.punt) {
                let queued = control
                    .as_deref_mut()
                    .is_some_and(|queue| queue.push_punt(ingress, packet.bytes_mut(), class));
                if queued {
                    packet.consume(crate::ConsumeReason::PuntToControl);
                    consumed += 1;
                } else {
                    let reason = DropReason::Ipv6ControlQueueFull;
                    packet.recycle(reason);
                    dropped += 1;
                    trace.record(TraceEvent::Dropped { ingress, reason });
                }
                continue;
            }
        }
        // PPPoE, tunnels and SRv6 below take no IPv4 frame: the short way can
        // start here.
        if plain {
            let ingress = packet.ingress();
            let snapshot = all_vrfs.for_ingress(ingress);
            let nat = plain_ipv4::Nat {
                udp: nat44_udp_config,
                tcp: nat44_tcp_config,
                icmp: nat44_icmp_config,
            };
            // The forward firewall and NAT are the default VRF's: another VRF's
            // datagram goes the full way.
            let decided = if (firewall_config.is_none() && !nat.any())
                || snapshot.authority() == all_vrfs.authority()
            {
                plain_ipv4::decide(
                    packet.bytes_mut(),
                    snapshot,
                    all_vrfs,
                    ingress,
                    bridges.as_deref(),
                    firewall_config.is_some(),
                    nat,
                )
            } else {
                None
            };
            if let Some(decided) = decided {
                plain_ipv4::validated(&decided, ingress, trace);
                let snapshot = &snapshot.with_now(all_vrfs.now);
                let sent = if nat.any() {
                    plain_ipv4::translate(
                        packet.bytes_mut(),
                        snapshot,
                        ingress,
                        &decided,
                        nat,
                        &mut nat44_udp,
                        &mut nat44_tcp,
                        trace,
                    )
                    .and_then(|translated| match translated {
                        Some(decision) => plain_ipv4::send_translated(
                            &mut packet,
                            decision,
                            ingress,
                            &mut nat44_udp,
                            &mut nat44_tcp,
                            &mut nat44_icmp,
                            all_vrfs,
                            bridges.as_deref(),
                            trace,
                        ),
                        None => plain_ipv4::send(
                            &mut packet,
                            decided,
                            None,
                            all_vrfs,
                            bridges.as_deref(),
                            trace,
                        ),
                    })
                } else {
                    let planned = match firewall_config {
                        Some(config) => plain_ipv4::plan_firewall(
                            packet.bytes_mut(),
                            snapshot,
                            ingress,
                            &decided,
                            config,
                            &mut firewall,
                            &mut firewall_audit,
                            &mut icmpv4_errors,
                            trace,
                        )
                        .map(Some),
                        None => Ok(None),
                    };
                    planned.and_then(|plan| {
                        plain_ipv4::routed(&decided, trace);
                        let firewall = plan.map(|plan| {
                            let runtime = firewall
                                .as_deref_mut()
                                .expect("firewall plan requires a bound runtime");
                            (plan, runtime)
                        });
                        plain_ipv4::send(
                            &mut packet,
                            decided,
                            firewall,
                            all_vrfs,
                            bridges.as_deref(),
                            trace,
                        )
                    })
                };
                match sent {
                    Ok(port) => {
                        packet.commit(port);
                        tx_requested += 1;
                        trace.record(TraceEvent::TxRequested {
                            egress: decided.egress(),
                        });
                    }
                    Err(reason) => {
                        packet.recycle(reason);
                        dropped += 1;
                        trace.record(TraceEvent::Dropped { ingress, reason });
                    }
                }
                continue;
            }
        }
        // A PPPoE session's frame arrives again, out of its session, on the
        // session's interface; a tunnel's IPv6 packet, unwrapped, on its tunnel
        // interface.
        let received = crate::pppoe::receive(&mut packet, all_vrfs)
            .and_then(|()| crate::tunnel::receive(&mut packet, all_vrfs));
        let reason = match received {
            Ok(crate::tunnel::Received::Fragment) => {
                let ingress = packet.ingress();
                let queued = control
                    .as_deref_mut()
                    .is_some_and(|queue| queue.push_tunnel_fragment(ingress, packet.bytes_mut()));
                if queued {
                    packet.consume(crate::ConsumeReason::TunnelFragmentToControl);
                    consumed += 1;
                    continue;
                }
                Some(DropReason::Ipv6ControlQueueFull)
            }
            Ok(_) => None,
            Err(reason) => Some(reason),
        };
        if let Some(reason) = reason {
            let ingress = packet.ingress();
            packet.recycle(reason);
            dropped += 1;
            trace.record(TraceEvent::Dropped { ingress, reason });
            continue;
        }
        // A packet to one of the router's SRv6 SIDs: on to its next segment, or
        // unwrapped into the SID's VRF.
        let (vrf, via) = match crate::srv6::receive(&mut packet, all_vrfs, trace) {
            Ok(crate::srv6::Received::NotSid) => (None, None),
            Ok(crate::srv6::Received::Forward { via }) => (None, via),
            Ok(crate::srv6::Received::Unwrapped { vrf, via }) => (Some(vrf), via),
            // End.DX2 after another of the router's SIDs: the frame goes through
            // the member's bridge. (A frame straight to End.DX2 was taken with the
            // other overlays', above.) One for the bridge's own interface, or of a
            // member in no bridge, is dropped.
            Ok(crate::srv6::Received::ToMember { member }) => {
                let reason = DropReason::BridgeDropped;
                let staged = match bridges.as_deref_mut() {
                    Some(bridges) => bridge_stage(packet, bridges, all_vrfs, None, trace),
                    None => Ok(packet),
                };
                match staged {
                    Ok(packet) => {
                        packet.recycle(reason);
                        dropped += 1;
                        trace.record(TraceEvent::Dropped {
                            ingress: member,
                            reason,
                        });
                    }
                    Err(Ended::Transmitted) => tx_requested += 1,
                    Err(Ended::Consumed) => consumed += 1,
                    Err(Ended::Dropped) => dropped += 1,
                }
                continue;
            }
            Err(rejected) => {
                let ingress = packet.ingress();
                let reason = match rejected {
                    crate::srv6::Rejected::Drop(reason) => reason,
                    crate::srv6::Rejected::Error(reason, kind, code, parameter) => {
                        // No error to a source that claims to be the router (as the
                        // IPv6 checks drop such packets silently).
                        let forged = all_vrfs.ipv6.is_some_and(|fib| {
                            packet
                                .bytes_mut()
                                .get(22..38)
                                .and_then(|s| <[u8; 16]>::try_from(s).ok())
                                .is_some_and(|source| fib.is_local(source))
                        });
                        if let (Some(queue), Some(fib), false) =
                            (control.as_deref_mut(), all_vrfs.ipv6, forged)
                        {
                            queue.error(
                                packet.bytes_mut(),
                                all_vrfs,
                                fib,
                                ingress,
                                (kind, code, parameter),
                            );
                        }
                        reason
                    }
                };
                packet.recycle(reason);
                dropped += 1;
                trace.record(TraceEvent::Dropped { ingress, reason });
                continue;
            }
        };
        // Every VRF runs on the outer snapshot's clock.
        let unwrapped = vrf.is_some();
        let snapshot = match vrf {
            Some(vrf) => all_vrfs.for_vrf(vrf),
            None => all_vrfs.for_ingress(packet.ingress()),
        };
        let snapshot = &snapshot.with_now(all_vrfs.now);
        // End.DX4: the unwrapped IPv4 packet goes to the SID's adjacency.
        let ipv4_via =
            via.filter(|_| packet::read_u16(packet.bytes_mut(), 12) == Some(crate::IPV4_ETHERTYPE));
        let snapshot = &match ipv4_via {
            Some((egress, hop)) => {
                let mut next_hop = [0; 4];
                next_hop.copy_from_slice(&hop[..4]);
                snapshot.with_ipv4_via(egress, crate::Ipv4Address::from_octets(next_hop))
            }
            None => *snapshot,
        };
        if let Some(fib) = snapshot.ipv6 {
            if packet::read_u16(packet.bytes_mut(), 12) == Some(crate::IPV6_ETHERTYPE) {
                let outer = all_vrfs.authority();
                // The forward firewall is the default VRF's: it guards what enters or
                // leaves through that VRF's interfaces.
                let guarded = |egress: IfId| {
                    snapshot.authority() == outer
                        || all_vrfs.for_ingress(egress).authority() == outer
                };
                let firewall_service = crate::ipv6::FirewallService {
                    outer: all_vrfs,
                    config: firewall_config,
                    runtime: &mut firewall,
                    audit: &mut firewall_audit,
                    blocked: all_vrfs.ipv6_forwarding_blocked,
                };
                match crate::ipv6::complete(
                    packet,
                    snapshot,
                    fib,
                    guarded,
                    firewall_service,
                    control.as_deref_mut(),
                    vlans,
                    bridges.as_deref_mut(),
                    via,
                    trace,
                ) {
                    crate::ipv6::Completed::Transmitted => tx_requested += 1,
                    crate::ipv6::Completed::Dropped => dropped += 1,
                    crate::ipv6::Completed::Consumed => consumed += 1,
                }
                continue;
            }
        }
        // NAT and firewall configurations are bound to the outer snapshot's VRF;
        // a packet decided with another VRF's snapshot goes without them, unless it
        // would leave through that VRF's interfaces: then it is dropped (fail closed),
        // never let past them.
        let foreign = snapshot.authority() != all_vrfs.authority();
        let guarded = foreign
            && (nat44_udp_config.is_some()
                || nat44_tcp_config.is_some()
                || nat44_icmp_config.is_some()
                || firewall_config.is_some());
        // UDP or TCP to the public address on a port outside the NAT pool is the
        // router's own (its services and the replies to its own traffic): NAT
        // leaves it alone and it is delivered as to any router address.
        let to_router = !foreign
            && outside_nat_pool(
                packet.bytes_mut(),
                nat44_udp_config,
                nat44_tcp_config,
                nat44_udp.as_deref().map(Nat44UdpRuntime::static_mappings),
                nat44_tcp.as_deref().map(Nat44TcpRuntime::static_mappings),
            );
        let parked_nat = if foreign || to_router {
            Some((
                nat44_udp_config.take(),
                nat44_udp.take(),
                nat44_tcp_config.take(),
                nat44_tcp.take(),
                nat44_icmp_config.take(),
                nat44_icmp.take(),
            ))
        } else {
            None
        };
        let mut parked = if foreign {
            Some((
                firewall_config.take(),
                firewall.take(),
                firewall_audit.take(),
            ))
        } else {
            None
        };
        'packet: {
            let ingress = packet.ingress();
            let nat_now_ms = all_vrfs.now.0;
            let mut firewall_plan = None;
            // NAT-FRAG: a first fragment admitted by the association table
            // before its decision, and the rewrite it left with.
            let mut first_fragment: Option<Ipv4FragmentFirstTicket> = None;
            let mut first_template: Option<Ipv4FragmentTemplate> = None;
            let result = {
                let frame = packet.bytes_mut();
                // One read of the flags word for a frame that is not a fragment.
                let fragment = match fragment_tracking.as_deref_mut() {
                    Some(tracker) if is_ipv4_fragment(frame) => tracked_fragment(
                        &*frame,
                        snapshot,
                        ingress,
                        nat44_udp_config,
                        nat44_tcp_config,
                        nat44_icmp_config,
                    )
                    .map(|(ipv4, info)| (tracker, ipv4, info)),
                    _ => None,
                };
                let decided = match fragment {
                    Some((tracker, ipv4, info)) if !info.is_first() => decide_later_fragment(
                        &*frame, snapshot, ingress, ipv4, info, tracker, nat_now_ms,
                    ),
                    Some((tracker, ipv4, info)) => admit_first_fragment(
                        &*frame, snapshot, ingress, ipv4, info, tracker, nat_now_ms,
                    )
                    .and_then(|ticket| {
                        first_fragment = Some(ticket);
                        decide(
                            &*frame,
                            snapshot,
                            ingress,
                            true,
                            &mut icmpv4_errors,
                            nat44_udp_config,
                            &mut nat44_udp,
                            nat44_tcp_config,
                            &mut nat44_tcp,
                            nat44_icmp_config,
                            &mut nat44_icmp,
                            firewall_config,
                            &mut firewall,
                            &mut firewall_audit,
                            &mut firewall_plan,
                            trace,
                        )
                    }),
                    None => decide(
                        &*frame,
                        snapshot,
                        ingress,
                        false,
                        &mut icmpv4_errors,
                        nat44_udp_config,
                        &mut nat44_udp,
                        nat44_tcp_config,
                        &mut nat44_tcp,
                        nat44_icmp_config,
                        &mut nat44_icmp,
                        firewall_config,
                        &mut firewall,
                        &mut firewall_audit,
                        &mut firewall_plan,
                        trace,
                    ),
                };
                decided
                    .and_then(|decision| {
                        let leaves = !matches!(
                            decision,
                            PacketDecision::ConsumeArp(_)
                                | PacketDecision::ConsumeIpv4Local
                                | PacketDecision::ConsumeFragmentHeld
                        );
                        if guarded
                            && leaves
                            && all_vrfs.for_ingress(decision.egress()).authority()
                                == all_vrfs.authority()
                        {
                            // Into the default VRF: its firewall judges the datagram
                            // as one of its own; NAT does not translate another
                            // VRF's, so with NAT on it is dropped.
                            let nat_on = parked_nat.as_ref().is_some_and(|nat| {
                                nat.0.is_some() || nat.2.is_some() || nat.4.is_some()
                            });
                            let services = parked.as_mut().filter(|_| !nat_on);
                            let Some((Some(config), runtime, audit)) = services else {
                                return Err(DropReason::VrfLeakIntoServices);
                            };
                            // As for the default VRF's own: only with the rules
                            // these tables were made with, and an invalid one is
                            // counted.
                            let runtime = require_firewall_runtime(all_vrfs, config, runtime)?;
                            let ipv4 = validate_ipv4_frame(frame)?;
                            let validated =
                                observe_forward_firewall(frame, ipv4, runtime, all_vrfs.now)?;
                            let packet =
                                firewall_packet(ingress, decision.egress(), ipv4, validated, None);
                            firewall_plan = Some(plan_firewall_packet(
                                packet, config, runtime, audit, nat_now_ms,
                            )?);
                        }
                        Ok(decision)
                    })
                    .and_then(|decision| {
                        prevalidate_nat(
                            decision,
                            nat44_udp.as_deref(),
                            nat44_tcp.as_deref(),
                            nat44_icmp.as_deref(),
                            nat_now_ms,
                        )?;
                        if matches!(
                            decision,
                            PacketDecision::ConsumeArp(_)
                                | PacketDecision::ConsumeIpv4Local
                                | PacketDecision::ConsumeFragmentHeld
                        ) {
                            Ok((decision, None))
                        } else {
                            // After every plan is known to commit and before the
                            // frame is rewritten, so the error quotes the datagram
                            // as received and no NAT or firewall state is created
                            // for a datagram that is not sent. A DF-clear datagram
                            // that is fragmented is admitted here too (bound and
                            // slot checked), so a refused one commits nothing.
                            let fragment = check_egress_mtu(
                                &*frame,
                                snapshot,
                                all_vrfs,
                                ingress,
                                decision,
                                &mut icmpv4_errors,
                                fragmentation.as_deref(),
                                trace,
                            )?;
                            // ICMP-REDIRECT: one compare for a plain forward;
                            // a datagram leaving through its ingress interface
                            // goes to the cold check. After every drop the
                            // decision can still take (URPF, the forward
                            // firewall's allow, TTL, MTU) and before the rewrite,
                            // so the Redirect quotes the datagram as received.
                            // NAT, hairpin, and translated-error decisions are
                            // other variants and never get one.
                            if let PacketDecision::Ipv4(forwarding) = decision {
                                // Not for what a SID unwrapped: its sender is not
                                // on the link, and the SID may name the next hop.
                                if forwarding.egress == ingress && !unwrapped {
                                    redirect_to_better_first_hop(
                                        &*frame,
                                        snapshot,
                                        ingress,
                                        is_nat_outside(
                                            ingress,
                                            nat44_udp_config,
                                            nat44_tcp_config,
                                            nat44_icmp_config,
                                        ),
                                        &mut icmpv4_errors,
                                        trace,
                                    );
                                }
                            }
                            apply_decision(frame, decision)?;
                            // Only for a datagram the core commits for TX: a plan,
                            // MTU, or firewall drop consumes no ID (a later backend
                            // TX rejection does not return it). A fragmented
                            // datagram takes its ID here, so every fragment carries
                            // the generated ID.
                            rewrite_translated_non_atomic_id(
                                frame,
                                decision,
                                &mut nat44_udp,
                                &mut nat44_tcp,
                                &mut nat44_icmp,
                                nat_now_ms,
                            )?;
                            // After NAT's rewrite, which writes the whole TCP
                            // checksum it computed from the frame as received.
                            crate::tcp_mss::apply(
                                all_vrfs,
                                frame,
                                ingress,
                                Some(decision.egress()),
                            );
                            // NAT-FRAG: the first fragment as it leaves (addresses,
                            // MACs, and the ID generated above) is what every later
                            // fragment of its datagram gets.
                            if first_fragment.is_some() {
                                first_template = Ipv4FragmentTemplate::capture(
                                    frame,
                                    decision.egress(),
                                )
                                .map(|template| {
                                    template.keeping_ttl(snapshot.is_kernel_ingress(ingress))
                                });
                            }
                            // The last fallible step is above: staging cannot fail
                            // for a plan admitted by check_egress_mtu.
                            if let Some(plan) = fragment {
                                fragmentation
                                    .as_deref_mut()
                                    .expect("an admitted fragment plan has a runtime")
                                    .stage(frame, plan, decision.egress());
                            }
                            Ok((decision, fragment.map(Ipv4FragmentPlan::fragments)))
                        }
                    })
                    .map(|(decision, fragments)| PlannedPacket {
                        decision,
                        firewall: firewall_plan,
                        fragments,
                    })
            };
            match result {
                Ok(PlannedPacket {
                    decision: PacketDecision::ConsumeArp(disposition),
                    ..
                }) => {
                    packet.consume(ConsumeReason::ArpControl);
                    consumed += 1;
                    trace.record(TraceEvent::Consumed {
                        ingress,
                        reason: ConsumeReason::ArpControl,
                        disposition,
                    });
                }
                Ok(PlannedPacket {
                    decision: PacketDecision::ConsumeFragmentHeld,
                    ..
                }) => {
                    packet.consume(ConsumeReason::Ipv4FragmentHeld);
                    consumed += 1;
                    trace.record(TraceEvent::Ipv4FragmentHeld {
                        ingress,
                        reason: ConsumeReason::Ipv4FragmentHeld,
                    });
                }
                Ok(PlannedPacket {
                    decision: PacketDecision::ConsumeIpv4Local,
                    ..
                }) => {
                    if let Some(ticket) = first_fragment {
                        if let Some(tracker) = fragment_tracking.as_deref_mut() {
                            tracker.commit_deny(ticket, nat_now_ms);
                        }
                    }
                    // To the kernel, the router's host, as to a host behind a port: through
                    // the forward firewall, out of the VRF's kernel interface.
                    let admitted = match (
                        snapshot.local_to_control,
                        firewall_config,
                        all_vrfs.kernel_interface_of(snapshot),
                    ) {
                        (true, Some(config), Some(kernel))
                            if snapshot.authority() == all_vrfs.authority() =>
                        {
                            admit_ipv4_to_kernel(
                                packet.bytes_mut(),
                                ingress,
                                kernel,
                                all_vrfs,
                                config,
                                &mut firewall,
                                &mut firewall_audit,
                            )
                        }
                        _ => Ok(()),
                    };
                    if let Err(reason) = admitted {
                        packet.recycle(reason);
                        dropped += 1;
                        trace.record(TraceEvent::Dropped { ingress, reason });
                    } else {
                        let reason = if snapshot.local_to_control {
                            if let Some(queue) = control.as_deref_mut() {
                                crate::tcp_mss::apply(all_vrfs, packet.bytes_mut(), ingress, None);
                                queue.push_local(ingress, packet.bytes_mut());
                            }
                            ConsumeReason::LocalToControl
                        } else {
                            ConsumeReason::Ipv4LocalUnsupported
                        };
                        packet.consume(reason);
                        consumed += 1;
                        trace.record(TraceEvent::Ipv4LocalConsumed { ingress, reason });
                    }
                }
                Ok(planned) => {
                    let decision = planned.decision;
                    let egress = decision.egress();
                    commit_nat(
                        decision,
                        &mut nat44_udp,
                        &mut nat44_tcp,
                        &mut nat44_icmp,
                        nat_now_ms,
                        ingress,
                        trace,
                    );
                    if let Some(plan) = planned.firewall {
                        // Another VRF's datagram into the default VRF: the firewall
                        // set aside for it planned it.
                        let parked_runtime = parked.as_mut().and_then(|p| p.1.as_deref_mut());
                        firewall
                            .as_deref_mut()
                            .or(parked_runtime)
                            .expect("firewall plan requires a bound runtime")
                            .commit(plan)
                            .expect("sequential packet path keeps firewall plan authority stable");
                    }
                    if let Some(tracker) = fragment_tracking.as_deref_mut() {
                        if let Some(ticket) = first_fragment {
                            // After the first fragment's own staging when it
                            // is fragmented (its pieces go first, the held
                            // fragments follow). A first fragment sent whole
                            // goes out before them from RX; receivers
                            // reassemble either way. The
                            // template is read from a frame the decision just
                            // rewrote, so it is always there; a missing one
                            // would fail closed (refusing the datagram).
                            debug_assert!(
                                first_template.is_some(),
                                "a rewritten first fragment has a template"
                            );
                            match first_template {
                                Some(template) => tracker.commit_allow(
                                    ticket,
                                    template,
                                    snapshot,
                                    fragmentation.as_deref_mut(),
                                    nat_now_ms,
                                ),
                                None => tracker.commit_deny(ticket, nat_now_ms),
                            }
                        }
                        if let PacketDecision::FragmentFollow(follow) = decision {
                            tracker.followed(follow.entry);
                        }
                    }
                    if let Some(fragments) = planned.fragments {
                        // The datagram lives on in its fragmentation slot; the
                        // received frame goes back to the backend.
                        packet.consume(ConsumeReason::Ipv4Fragmented);
                        consumed += 1;
                        trace.record(TraceEvent::Ipv4FragmentationQueued {
                            ingress,
                            egress,
                            fragments,
                            reason: ConsumeReason::Ipv4Fragmented,
                        });
                        break 'packet;
                    }
                    let egress = match crate::tunnel::of(all_vrfs.tunnels, egress) {
                        Some(tunnel) => {
                            match crate::tunnel::transmit(&mut packet, tunnel, all_vrfs, trace) {
                                Ok(underlying) => underlying,
                                Err(reason) => {
                                    packet.recycle(reason);
                                    dropped += 1;
                                    trace.record(TraceEvent::Dropped { ingress, reason });
                                    break 'packet;
                                }
                            }
                        }
                        None => egress,
                    };
                    let egress = match all_vrfs.srv6_policy(egress) {
                        Some(policy) => {
                            match crate::srv6::transmit(&mut packet, policy, all_vrfs, trace) {
                                Ok(underlying) => underlying,
                                Err(not) => {
                                    let reason = match not {
                                        crate::srv6::NotWrapped::Drop(reason) => reason,
                                        crate::srv6::NotWrapped::TooBig(_) => {
                                            DropReason::Srv6MtuExceeded
                                        }
                                    };
                                    packet.recycle(reason);
                                    dropped += 1;
                                    trace.record(TraceEvent::Dropped { ingress, reason });
                                    break 'packet;
                                }
                            }
                        }
                        None => egress,
                    };
                    let egress = match crate::pppoe::of(all_vrfs.pppoe, egress) {
                        Some(session) => {
                            match crate::pppoe::transmit(&mut packet, session, all_vrfs) {
                                Ok(parent) => parent,
                                Err(reason) => {
                                    packet.recycle(reason);
                                    dropped += 1;
                                    trace.record(TraceEvent::Dropped { ingress, reason });
                                    break 'packet;
                                }
                            }
                        }
                        None => egress,
                    };
                    // Out of an IRB: to the member the destination is on, or flooded.
                    let member = match bridges.as_deref_mut() {
                        Some(bridges) => {
                            bridges.transmit(egress, packet.bytes_mut(), all_vrfs.now.0)
                        }
                        None => Ok(Some((egress, None))),
                    };
                    let (member, to) = match member {
                        // The IRB's own MTU was checked; a member's may be less.
                        Ok(Some((member, _)))
                            if member != egress
                                && !all_vrfs.member_carries(member, packet.bytes_mut().len()) =>
                        {
                            let reason = DropReason::BridgeMemberMtuExceeded;
                            packet.recycle(reason);
                            dropped += 1;
                            trace.record(TraceEvent::Dropped { ingress, reason });
                            break 'packet;
                        }
                        Ok(Some(member)) => member,
                        Ok(None) => {
                            packet.consume(crate::ConsumeReason::BridgeFlooded);
                            consumed += 1;
                            break 'packet;
                        }
                        Err(reason) => {
                            packet.recycle(reason);
                            dropped += 1;
                            trace.record(TraceEvent::Dropped { ingress, reason });
                            break 'packet;
                        }
                    };
                    let irb = |id: IfId| {
                        bridges
                            .as_deref()
                            .is_some_and(|bridges| bridges.irb_of(id).is_some())
                    };
                    match crate::overlay::transmit_member(
                        &mut packet,
                        member,
                        to,
                        all_vrfs,
                        irb,
                        trace,
                    ) {
                        Ok(port) => {
                            packet.commit(port);
                            tx_requested += 1;
                        }
                        Err(reason) => {
                            packet.recycle(reason);
                            dropped += 1;
                            trace.record(TraceEvent::Dropped { ingress, reason });
                            break 'packet;
                        }
                    }
                    if let PacketDecision::ArpReply(arp) = decision {
                        trace.record(TraceEvent::ArpReplyRequested {
                            egress,
                            target_protocol: crate::Ipv4Address::from_octets(
                                arp.requester_protocol,
                            ),
                        });
                    }
                    if let PacketDecision::Icmpv4EchoReply(icmp) = decision {
                        trace.record(TraceEvent::Icmpv4EchoReplyRequested {
                            egress,
                            source: crate::Ipv4Address::from_octets(icmp.local_ip),
                            destination: crate::Ipv4Address::from_octets(icmp.requester_ip),
                        });
                    }
                    trace.record(TraceEvent::TxRequested { egress });
                }
                Err(reason) => {
                    if let Some(ticket) = first_fragment {
                        if let Some(tracker) = fragment_tracking.as_deref_mut() {
                            tracker.commit_deny(ticket, nat_now_ms);
                        }
                    }
                    if reason == Ipv4SourceValidationFailed {
                        trace_source_validation_failure(
                            packet.bytes_mut(),
                            snapshot,
                            ingress,
                            trace,
                        );
                    }
                    packet.recycle(reason);
                    dropped += 1;
                    trace.record(TraceEvent::Dropped { ingress, reason });
                }
            }
        }
        if let Some(parked) = parked_nat {
            nat44_udp_config = parked.0;
            nat44_udp = parked.1;
            nat44_tcp_config = parked.2;
            nat44_tcp = parked.3;
            nat44_icmp_config = parked.4;
            nat44_icmp = parked.5;
        }
        if let Some(parked) = parked {
            firewall_config = parked.0;
            firewall = parked.1;
            firewall_audit = parked.2;
        }
    }
    let completion = batch.finish();
    let report = BatchReport {
        received,
        tx_requested,
        dropped,
        consumed,
        completion,
    };
    let invariants_hold = report.invariants_hold();
    debug_assert!(
        invariants_hold,
        "backend batch accounting violates the forwarding contract"
    );
    if invariants_hold {
        trace.record(TraceEvent::BatchCompleted {
            tx_accepted: report.completion.tx_accepted,
            tx_rejected: report.completion.tx_rejected,
        });
    }
    report
}

/// Checks, before the packet is rewritten, that the runtime will take the NAT
/// plan of `decision`, so a plan it would refuse (stale or corrupt reuse lists
/// or indexes) is a counted drop, never a worker panic.
fn prevalidate_nat(
    decision: PacketDecision,
    nat44_udp: Option<&Nat44UdpRuntime<'_>>,
    nat44_tcp: Option<&Nat44TcpRuntime<'_>>,
    nat44_icmp: Option<&Nat44IcmpRuntime<'_>>,
    nat_now_ms: u64,
) -> Result<(), DropReason> {
    if let PacketDecision::Nat44Udp(nat) = decision {
        let runtime = nat44_udp.ok_or(DropReason::Nat44UdpRuntimeUnavailable)?;
        match nat.transition {
            Nat44UdpTransition::Outbound(plan) => runtime
                .prevalidate_outbound_commit(plan, nat_now_ms)
                .map_err(|_| DropReason::Nat44UdpConfigMismatch)?,
            Nat44UdpTransition::Inbound(plan) | Nat44UdpTransition::Hairpin(plan) => {
                runtime
                    .prevalidate_inbound_commit(plan, nat_now_ms)
                    .map_err(|_| DropReason::Nat44UdpConfigMismatch)?;
            }
        }
    }
    if let PacketDecision::Nat44Tcp(nat) = decision {
        let runtime = nat44_tcp.ok_or(DropReason::Nat44TcpRuntimeUnavailable)?;
        match nat.transition {
            Nat44TcpTransition::Outbound(plan) => runtime
                .prevalidate_outbound_commit(plan, nat_now_ms)
                .map_err(|_| DropReason::Nat44TcpConfigMismatch)?,
            Nat44TcpTransition::Inbound(plan) | Nat44TcpTransition::Hairpin(plan) => {
                runtime
                    .prevalidate_inbound_commit(plan, nat_now_ms)
                    .map_err(|_| DropReason::Nat44TcpConfigMismatch)?;
            }
        }
    }
    if let PacketDecision::Nat44Icmp(nat) = decision {
        let runtime = nat44_icmp.ok_or(DropReason::Nat44IcmpRuntimeUnavailable)?;
        match nat.transition {
            Nat44IcmpTransition::Outbound(plan) => runtime
                .prevalidate_outbound_commit(plan, nat_now_ms)
                .map_err(|_| DropReason::Nat44IcmpConfigMismatch)?,
            Nat44IcmpTransition::Inbound(plan) => runtime
                .prevalidate_inbound_commit(plan, nat_now_ms)
                .map_err(|_| DropReason::Nat44IcmpConfigMismatch)?,
        }
    }
    Ok(())
}

/// Commits the NAT plan of a `decision` [`prevalidate_nat`] passed, and
/// records its disposition.
#[allow(clippy::too_many_arguments)]
fn commit_nat<T: TraceSink>(
    decision: PacketDecision,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    nat44_icmp: &mut Option<&mut Nat44IcmpRuntime<'_>>,
    nat_now_ms: u64,
    ingress: IfId,
    trace: &mut T,
) {
    if let PacketDecision::Nat44Udp(nat) = decision {
        let runtime = nat44_udp
            .as_deref_mut()
            .expect("NAT decision requires a bound runtime");
        match nat.transition {
            Nat44UdpTransition::Outbound(plan) => {
                runtime
                    .commit_outbound(plan, nat_now_ms)
                    .expect("sequential packet path keeps UDP NAT plan current");
            }
            Nat44UdpTransition::Inbound(plan) => {
                runtime
                    .commit_inbound(plan, nat_now_ms)
                    .expect("sequential packet path keeps UDP NAT plan current");
            }
            Nat44UdpTransition::Hairpin(plan) => {
                runtime
                    .commit_hairpin_inbound(plan, nat_now_ms)
                    .expect("sequential packet path keeps UDP NAT plan current");
            }
        }
        trace.record(TraceEvent::Nat44Udp {
            ingress,
            disposition: nat.disposition,
        });
    }
    if let PacketDecision::Nat44Tcp(nat) = decision {
        if let Some(runtime) = nat44_tcp.as_deref_mut() {
            match nat.transition {
                Nat44TcpTransition::Outbound(plan) => {
                    runtime.commit_prevalidated_outbound(plan, nat_now_ms);
                }
                Nat44TcpTransition::Inbound(plan) => {
                    runtime.commit_prevalidated_inbound(plan, nat_now_ms);
                }
                Nat44TcpTransition::Hairpin(plan) => {
                    runtime.commit_prevalidated_hairpin_inbound(plan, nat_now_ms);
                }
            }
        }
        trace.record(TraceEvent::Nat44Tcp {
            ingress,
            disposition: nat.disposition,
        });
    }
    if let PacketDecision::Nat44Icmp(nat) = decision {
        let runtime = nat44_icmp
            .as_deref_mut()
            .expect("ICMP query NAT decision requires a bound runtime");
        match nat.transition {
            Nat44IcmpTransition::Outbound(plan) => runtime
                .commit_outbound(plan, nat_now_ms)
                .expect("sequential packet path keeps ICMP query NAT plan current"),
            Nat44IcmpTransition::Inbound(plan) => runtime
                .commit_inbound(plan, nat_now_ms)
                .expect("sequential packet path keeps ICMP query NAT plan current"),
        }
        trace.record(TraceEvent::Nat44Icmp {
            ingress,
            disposition: nat.disposition,
        });
    }
    if let PacketDecision::Nat44Icmpv4(nat) = decision {
        trace.record(TraceEvent::Nat44Icmpv4 {
            ingress,
            disposition: nat.disposition,
        });
    }
}

/// The egress MTU rule of RFC 1812 §4.2.2.7 for every IPv4 decision that
/// sends the received frame (forwarded, NAT-translated, hairpinned,
/// translated ICMP error, local Echo Reply).
///
/// NAT never changes the datagram length, so the received Total Length is
/// the length on the egress link. A datagram of at most the egress MTU
/// passes (one indexed interface lookup and one compare). A longer one is
/// discarded:
///
/// - DF set: [`DropReason::Ipv4FragmentationNeeded`], and an ICMP
///   Destination Unreachable, Fragmentation Needed and DF Set (Type 3,
///   Code 4) whose Next-Hop MTU is the egress MTU (RFC 1191 §4) goes to the
///   datagram's source (RFC 1812 §5.2.7.1) through the generated-ICMPv4
///   path: RFC 1812 §4.3.2.7 suppression (no error about an ICMP error, a
///   non-initial fragment, or a non-unicast source or destination), the
///   reverse route and its interface address as source (§4.3.2.4), the
///   reverse neighbor, the per-kind switch, and the limiter (§4.3.2.8).
///   The quote is the datagram as received, before any translation, so an
///   inside host behind the NAT sees its own datagram and an outside host
///   the one it sent to the public address.
/// - DF clear: fragmented (RFC 1812 §4.2.2.7, RFC 791 §3.2, MTU2 part B)
///   when a fragmentation runtime is bound and its policy is on: the
///   returned plan has passed the per-datagram bound and found a free slot
///   (otherwise a typed drop of the whole datagram, see
///   [`crate::Ipv4FragmentationRuntime`]). Without a runtime, or with
///   `enabled = false`, [`DropReason::Ipv4FragmentationRequired`] without
///   an error (Code 4 means DF set).
/// - A local Echo Reply: [`DropReason::Icmpv4EchoReplyExceedsMtu`]; the
///   router does not fragment its own datagrams.
///
/// A datagram within the MTU in a frame that carries bytes after its Total
/// Length beyond the MTU is [`DropReason::Ipv4FrameExceedsMtu`]: the
/// backend sends the whole frame, which must fit the link.
#[allow(clippy::too_many_arguments)]
fn check_egress_mtu<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    outer: &ForwardingSnapshot<'_>,
    ingress: IfId,
    decision: PacketDecision,
    icmpv4_errors: &mut Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    fragmentation: Option<&Ipv4FragmentationRuntime<'_>>,
    trace: &mut T,
) -> Result<Option<Ipv4FragmentPlan>, DropReason> {
    if matches!(
        decision,
        PacketDecision::ArpReply(_)
            | PacketDecision::ConsumeArp(_)
            | PacketDecision::ConsumeIpv4Local
            | PacketDecision::ConsumeFragmentHeld
    ) {
        return Ok(None);
    }
    let mtu = snapshot
        .interface(decision.egress())
        .ok_or(InterfaceMiss)?
        .mtu;
    let mtu = outer.carried_mtu(decision.egress(), mtu);
    let total_len =
        packet::read_u16(frame, packet::ETHERNET_HEADER_LEN + 2).ok_or(Ipv4HeaderTruncated)?;
    // The backend sends the whole frame: bytes after Total Length count too.
    let payload_len = frame.len() - packet::ETHERNET_HEADER_LEN;
    if total_len <= mtu {
        if payload_len > usize::from(mtu) {
            return Err(Ipv4FrameExceedsMtu);
        }
        return Ok(None);
    }
    exceeds_egress_mtu(
        frame,
        snapshot,
        ingress,
        decision,
        mtu,
        icmpv4_errors,
        fragmentation,
        trace,
    )
    .map(Some)
}

/// The cold half of [`check_egress_mtu`]: the datagram is longer than
/// `mtu`.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exceeds_egress_mtu<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    decision: PacketDecision,
    mtu: u16,
    icmpv4_errors: &mut Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    fragmentation: Option<&Ipv4FragmentationRuntime<'_>>,
    trace: &mut T,
) -> Result<Ipv4FragmentPlan, DropReason> {
    if matches!(decision, PacketDecision::Icmpv4EchoReply(_)) {
        return Err(Icmpv4EchoReplyExceedsMtu);
    }
    let ipv4 = validate_ipv4_frame(frame)?;
    let flags_fragment =
        packet::read_u16(frame, ipv4.header_offset + 6).ok_or(Ipv4HeaderTruncated)?;
    if flags_fragment & 0x4000 == 0 {
        return fragmentation.map_or(Err(Ipv4FragmentationRequired), |runtime| {
            runtime.plan(frame, mtu)
        });
    }
    if let Some((runtime, now)) = icmpv4_errors.as_mut() {
        let disposition = decide_icmpv4_error(
            frame,
            snapshot,
            ingress,
            ipv4,
            snapshot.destination_route(ipv4.destination),
            Icmpv4ErrorKind::DestinationUnreachableFragmentationNeeded,
            u32::from(mtu),
            runtime,
            *now,
            trace,
        );
        trace.record(TraceEvent::Icmpv4FragmentationNeededDisposition {
            ingress,
            disposition,
        });
    }
    Err(Ipv4FragmentationNeeded)
}

/// Whether `frame` is an IPv4 fragment (MF set or a Fragment Offset): the
/// one read the fast path pays for fragment association (NAT-FRAG).
#[inline]
fn is_ipv4_fragment(frame: &[u8]) -> bool {
    matches!(
        frame.get(12..packet::ETHERNET_HEADER_LEN + 8),
        Some([0x08, 0x00, _, _, _, _, _, _, flags, offset])
            if u16::from_be_bytes([*flags, *offset]) & 0x3fff != 0
    )
}

/// Whether `ipv4` is for a NAT public address.
fn nat_public_destination(
    ipv4: packet::ValidatedIpv4,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
) -> bool {
    nat44_udp_config.is_some_and(|config| config.public_address() == ipv4.destination)
        || nat44_tcp_config.is_some_and(|config| config.public_address() == ipv4.destination)
        || nat44_icmp_config.is_some_and(|config| config.public_address() == ipv4.destination)
}

/// A valid IPv4 fragment the association table handles (NAT-FRAG): every
/// fragment the router forwards or translates. A fragment for one of the
/// router's own addresses that is not a NAT public address
/// keeps the local path (no reassembly, ICMP4-006). `None` also for an
/// invalid IPv4 header, which the normal decision refuses.
#[cold]
#[inline(never)]
fn tracked_fragment(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
) -> Option<(packet::ValidatedIpv4, Ipv4FragmentInfo)> {
    let ipv4 = validate_ipv4_frame(frame).ok()?;
    let public =
        nat_public_destination(ipv4, nat44_udp_config, nat44_tcp_config, nat44_icmp_config);
    if !public && snapshot.is_local_ipv4(ipv4.destination) {
        return None;
    }
    parse_fragment(frame, ipv4, ingress).map(|info| (ipv4, info))
}

/// Admits a first fragment before its decision (NAT-FRAG): the same L2 and
/// IPv4 ingress checks as the decision (so a frame the decision would refuse
/// for them leaves no entry), RFC 791 structure, and room in the table.
#[cold]
#[inline(never)]
fn admit_first_fragment(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    info: Ipv4FragmentInfo,
    tracker: &mut Ipv4FragmentTracker<'_>,
    now_ms: u64,
) -> Result<Ipv4FragmentFirstTicket, DropReason> {
    validate_ethernet_ingress(frame, snapshot, ingress, IPV4_ETHERTYPE)?;
    validate_ipv4_ingress(snapshot, ingress, ipv4)?;
    info.check_structure()?;
    tracker.admit_first(info, now_ms)
}

/// Decides a later fragment (Fragment Offset not 0, NAT-FRAG) without a
/// transport header: the L2 and IPv4 ingress checks, no options, RFC 791
/// structure, no overlap with the transport header (RFC 1858, RFC 3128),
/// then its first fragment's decision through the association table:
/// forwarded with the first fragment's rewrite, refused, or held until the
/// first fragment arrives. A TTL that expires drops it before the table
/// and without an ICMP error (RFC 1812 §4.3.2.7: none about a non-initial
/// fragment).
#[cold]
#[inline(never)]
fn decide_later_fragment(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    info: Ipv4FragmentInfo,
    tracker: &mut Ipv4FragmentTracker<'_>,
    now_ms: u64,
) -> Result<PacketDecision, DropReason> {
    validate_ethernet_ingress(frame, snapshot, ingress, IPV4_ETHERTYPE)?;
    validate_ipv4_ingress(snapshot, ingress, ipv4)?;
    if ipv4.header_len != 20 {
        return Err(Ipv4OptionsUnsupported);
    }
    info.check_structure()?;
    info.check_static_overlap()?;
    // Before the table: a fragment that could never leave neither holds a
    // slot nor counts as its datagram's progress; a refused datagram still
    // records its data so that its entry can complete early.
    if ipv4.ttl <= 1 && !snapshot.is_kernel_ingress(ingress) {
        tracker.ttl_expired(info, now_ms);
        return Err(Ipv4TtlExpired);
    }
    let frame_len = ipv4.header_offset + ipv4.total_len;
    match tracker.follow(info, frame, frame_len, now_ms)? {
        Ipv4FragmentFollow::Allow { entry, template } => {
            Ok(PacketDecision::FragmentFollow(FragmentFollowDecision {
                entry,
                template,
            }))
        }
        Ipv4FragmentFollow::Deny => Err(Ipv4FragmentFirstDenied),
        Ipv4FragmentFollow::Held => Ok(PacketDecision::ConsumeFragmentHeld),
    }
}

#[allow(clippy::too_many_arguments)]
fn decide<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    first_fragment: bool,
    icmpv4_errors: &mut Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
    nat44_icmp: &mut Option<&mut Nat44IcmpRuntime<'_>>,
    firewall_config: Option<&FirewallConfig<'_>>,
    firewall: &mut Option<&mut FirewallRuntime<'_>>,
    firewall_audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    firewall_plan: &mut Option<FirewallPlan>,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    let ether_type = packet::read_u16(frame, 12).ok_or(EthernetHeaderTruncated)?;
    validate_ethernet_ingress(frame, snapshot, ingress, ether_type)?;
    match ether_type {
        IPV4_ETHERTYPE => decide_ipv4(
            frame,
            snapshot,
            ingress,
            first_fragment,
            icmpv4_errors,
            nat44_udp_config,
            nat44_udp,
            nat44_tcp_config,
            nat44_tcp,
            nat44_icmp_config,
            nat44_icmp,
            firewall_config,
            firewall,
            firewall_audit,
            firewall_plan,
            trace,
        ),
        ARP_ETHERTYPE => decide_arp(frame, snapshot, ingress, trace),
        _ => Err(UnsupportedEtherType),
    }
}

fn validate_ethernet_ingress(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ether_type: u16,
) -> Result<(), DropReason> {
    if !matches!(ether_type, IPV4_ETHERTYPE | ARP_ETHERTYPE) {
        return Ok(());
    }
    let interface = snapshot
        .interface(ingress)
        .ok_or(if ether_type == IPV4_ETHERTYPE {
            Ipv4IngressInterfaceUnknown
        } else {
            ArpIngressInterfaceUnknown
        })?;
    let destination_mac = frame.get(0..6).ok_or(EthernetHeaderTruncated)?;
    let source_mac = frame.get(6..12).ok_or(EthernetHeaderTruncated)?;
    if ether_type == IPV4_ETHERTYPE {
        if source_mac == [0; 6] {
            return Err(Ipv4EthernetSourceZero);
        }
        if source_mac == [0xff; 6] {
            return Err(Ipv4EthernetSourceBroadcast);
        }
        if source_mac[0] & 1 != 0 {
            return Err(Ipv4EthernetSourceMulticast);
        }
        if destination_mac == [0; 6] {
            return Err(Ipv4EthernetDestinationZero);
        }
        if destination_mac == [0xff; 6] {
            return Err(Ipv4EthernetDestinationBroadcast);
        }
        if destination_mac[0] & 1 != 0 {
            return Err(Ipv4EthernetDestinationMulticast);
        }
    } else {
        if source_mac == [0; 6] {
            return Err(ArpEthernetSourceZero);
        }
        if source_mac == [0xff; 6] {
            return Err(ArpEthernetSourceBroadcast);
        }
        if source_mac[0] & 1 != 0 {
            return Err(ArpEthernetSourceMulticast);
        }
        if destination_mac == [0; 6] {
            return Err(ArpEthernetDestinationZero);
        }
        if destination_mac == [0xff; 6] {
            return Ok(());
        }
        if destination_mac[0] & 1 != 0 {
            return Err(ArpEthernetDestinationMulticast);
        }
    }
    if destination_mac != interface.mac.0 {
        return Err(EthernetDestinationNotLocal);
    }
    Ok(())
}

/// The IPv4 ingress checks every received datagram passes before any
/// decision, state, or ICMP error: martian sources (RFC 1812 §5.3.7),
/// martian destinations, then the ingress interface's source validation
/// (URPF, RFC 1812 §5.3.8, RFC 3704), which reuses the source route lookup
/// of the martian checks. A failure is a silent drop.
fn validate_ipv4_ingress(
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
) -> Result<(), DropReason> {
    let source = ipv4.source.octets();
    if source == [255; 4] {
        return Err(Ipv4SourceLimitedBroadcast);
    }
    match source[0] {
        0 => return Err(Ipv4SourceUnspecifiedNetwork),
        127 => return Err(Ipv4SourceLoopback),
        224..=239 => return Err(Ipv4SourceMulticast),
        240..=255 => return Err(Ipv4SourceClassE),
        _ => {}
    }
    if snapshot.is_local_ipv4(ipv4.source) && !snapshot.is_kernel_ingress(ingress) {
        return Err(Ipv4SourceLocalAddress);
    }
    let source_route = snapshot.route_lookup(ipv4.source);
    if let Some(selected) = source_route {
        if selected.is_connected_network_address(ipv4.source) {
            return Err(Ipv4SourceNetworkAddress);
        }
        if selected.is_connected_directed_broadcast(ipv4.source) {
            return Err(Ipv4SourceDirectedBroadcast);
        }
    }

    let destination = ipv4.destination.octets();
    if destination == [255; 4] {
        return Err(Ipv4DestinationLimitedBroadcast);
    }
    match destination[0] {
        0 => return Err(Ipv4DestinationUnspecifiedNetwork),
        127 => return Err(Ipv4DestinationLoopback),
        224..=239 => return Err(Ipv4DestinationMulticast),
        240..=255 => return Err(Ipv4DestinationClassE),
        _ => {}
    }
    // URPF: no lookup of its own. With every interface off the bindings are
    // empty and this is one branch.
    if !snapshot
        .source_validation(ingress)
        .admits(ingress, source_route)
    {
        return Err(Ipv4SourceValidationFailed);
    }
    Ok(())
}

fn validate_ipv4_forward_destination(
    ipv4: packet::ValidatedIpv4,
    selected_route: Option<Route>,
) -> Result<(), DropReason> {
    if let Some(selected) = selected_route {
        if selected.is_connected_network_address(ipv4.destination) {
            return Err(Ipv4DestinationNetworkAddress);
        }
        if selected.is_connected_directed_broadcast(ipv4.destination) {
            return Err(Ipv4DestinationDirectedBroadcast);
        }
    }
    Ok(())
}

/// Whether the NAT configurations disagree on their realms (inside, outside,
/// public address).
fn combined_realm_mismatch(
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
) -> bool {
    matches!((nat44_udp_config, nat44_tcp_config), (Some(udp), Some(tcp)) if !tcp.realm_matches_udp(*udp))
        || nat44_icmp_config.is_some_and(|icmp| {
            nat44_udp_config.is_some_and(|udp| {
                !icmp.realm_matches(udp.inside(), udp.outside(), udp.public_address())
            }) || nat44_tcp_config.is_some_and(|tcp| {
                !icmp.realm_matches(tcp.inside(), tcp.outside(), tcp.public_address())
            })
        })
}

#[allow(clippy::too_many_arguments)]
fn decide_ipv4<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    first_fragment: bool,
    icmpv4_errors: &mut Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
    nat44_icmp: &mut Option<&mut Nat44IcmpRuntime<'_>>,
    firewall_config: Option<&FirewallConfig<'_>>,
    firewall: &mut Option<&mut FirewallRuntime<'_>>,
    firewall_audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    firewall_plan: &mut Option<FirewallPlan>,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    let mut ipv4 = match validate_ipv4_frame(frame) {
        Ok(ipv4) => ipv4,
        Err(Ipv4TotalLengthExceedsPacket) => {
            // RFC 1812 §5.2.2: a datagram the link truncated SHOULD get a
            // Parameter Problem pointing at Total Length; still discarded.
            if let Some((runtime, now)) = icmpv4_errors.as_mut() {
                truncated_parameter_problem(
                    frame,
                    snapshot,
                    ingress,
                    firewall_config.is_some(),
                    nat44_udp_config,
                    nat44_tcp_config,
                    runtime,
                    *now,
                    firewall.as_deref_mut(),
                    trace,
                );
            }
            return Err(Ipv4TotalLengthExceedsPacket);
        }
        Err(reason) => return Err(reason),
    };
    // Only the fragment association table admits a first fragment
    // (NAT-FRAG); the validators then check its transport header only.
    ipv4.first_fragment = first_fragment;
    trace.record(TraceEvent::Ipv4Validated {
        ingress,
        destination: ipv4.destination,
    });
    validate_ipv4_ingress(snapshot, ingress, ipv4)?;
    let local = snapshot.ipv4_via.is_none()
        && snapshot.is_ipv4_for_router(
            ingress,
            ipv4.destination,
            nat_public_destination(ipv4, nat44_udp_config, nat44_tcp_config, nat44_icmp_config),
        );
    let selected_route = if local {
        None
    } else {
        snapshot.destination_route(ipv4.destination)
    };
    // A discard route drops silently; a reject route is as no route (Destination
    // Unreachable).
    if selected_route.is_some_and(|route| route.egress() == IfId::DISCARD) {
        return Err(RouteDiscard);
    }
    let selected_route = selected_route.filter(|route| route.egress() != IfId::REJECT);
    if !local {
        validate_ipv4_forward_destination(ipv4, selected_route)?;
    }
    let nat_now = snapshot.now;
    let combined_realm_mismatch =
        combined_realm_mismatch(nat44_udp_config, nat44_tcp_config, nat44_icmp_config);
    // Inside-realm errors (RFC 5508 REQ-5, REQ-7) before the external
    // candidate, which would otherwise claim an inside error addressed to
    // the public address as a wrong-ingress external error.
    if is_nat44_icmpv4_inside_candidate(
        frame,
        snapshot,
        ingress,
        ipv4,
        local,
        selected_route,
        nat44_udp_config,
        nat44_tcp_config,
        nat44_icmp_config,
    ) {
        let related_firewall = firewall_config
            .map(|config| require_firewall_runtime(snapshot, config, firewall))
            .transpose()?;
        return decide_nat44_icmpv4_inside_error(
            frame,
            snapshot,
            ingress,
            ipv4,
            selected_route,
            nat44_udp_config,
            nat44_udp,
            nat44_tcp_config,
            nat44_tcp,
            nat44_icmp_config,
            nat44_icmp,
            nat_now,
            combined_realm_mismatch,
            related_firewall,
            firewall_audit,
            trace,
        );
    }
    if is_nat44_icmpv4_candidate(
        frame,
        ipv4,
        nat44_udp_config,
        nat44_tcp_config,
        nat44_icmp_config,
    ) {
        let related_firewall = firewall_config
            .map(|config| require_firewall_runtime(snapshot, config, firewall))
            .transpose()?;
        return decide_nat44_icmpv4_frag_needed(
            frame,
            snapshot,
            ingress,
            ipv4,
            icmpv4_errors,
            nat44_udp_config,
            nat44_udp,
            nat44_tcp_config,
            nat44_tcp,
            nat44_icmp_config,
            nat44_icmp,
            nat_now,
            combined_realm_mismatch,
            related_firewall,
            firewall_audit,
            trace,
        );
    }
    // ICMP queries addressed to the public address (N5). A request is for
    // the router, which owns that address, from either realm; only a reply
    // arriving from the outside can name a query mapping.
    let icmp_reply_to_public = nat44_icmp_config.is_some_and(|config| {
        ipv4.destination == config.public_address()
            && peek_icmp_type(frame, ipv4).is_some_and(is_query_reply)
    });
    if let Some(config) = nat44_icmp_config {
        if ipv4.destination == config.public_address() {
            if nat_inside(snapshot, ingress, ipv4.source, config.inside())
                && peek_icmp_type(frame, ipv4).is_some_and(is_query_request)
            {
                return decide_local_ipv4_with_errors(
                    frame,
                    snapshot,
                    ingress,
                    ipv4,
                    icmpv4_errors,
                    firewall.as_deref_mut(),
                    trace,
                );
            }
            if icmp_reply_to_public && ingress != config.outside() {
                return nat44_icmp_drop(ingress, Nat44IcmpWrongIngress, trace);
            }
        }
    }
    let nat_inbound_candidate = nat44_udp_config
        .is_some_and(|config| ipv4.destination == config.public_address() && ipv4.protocol == 17)
        || nat44_tcp_config.is_some_and(|config| {
            ipv4.destination == config.public_address() && ipv4.protocol == 6
        })
        || icmp_reply_to_public;
    let mut firewall_validated = None;
    // A forwarded ICMPv4 error passes the firewall as RELATED to the flow it quotes
    // (RFC 1191, RFC 1812 5.2.7), as IPv6's do (`firewall6`), not by the rules.
    let related_error = firewall_config.is_some()
        && !local
        && !nat_inbound_candidate
        && is_related_icmpv4_error_candidate(frame, ipv4);
    if let Some(config) = firewall_config {
        if (!local || nat_inbound_candidate) && !related_error {
            let runtime = require_firewall_runtime(snapshot, config, firewall)?;
            let validated = observe_forward_firewall(frame, ipv4, runtime, nat_now)?;
            observe_combined_nat_security_time(
                snapshot,
                ingress,
                ipv4,
                validated,
                nat44_udp_config,
                nat44_udp,
                nat44_tcp_config,
                nat44_tcp,
                nat44_icmp_config,
                nat44_icmp,
                nat_now,
                trace,
            )?;
            firewall_validated = Some(validated);
        }
    }
    if combined_realm_mismatch
        && (matches!(ipv4.protocol, 6 | 17) || icmp_reply_to_public)
        && (nat44_udp_config.is_some_and(|config| ipv4.destination == config.public_address())
            || nat44_tcp_config.is_some_and(|config| ipv4.destination == config.public_address()))
    {
        return reject_combined_realm_mismatch(ingress, nat44_udp, nat44_tcp, trace);
    }
    if let Some(config) = nat44_tcp_config {
        if ipv4.protocol == 6
            && (nat_inside(snapshot, ingress, ipv4.source, config.inside())
                || ipv4.destination == config.public_address())
            && !combined_realm_mismatch
            && firewall_config.is_none()
        {
            observe_nat44_tcp_candidate_if_present(
                snapshot, config, nat44_tcp, nat_now, ingress, trace,
            )?;
        }
    }
    if let Some(config) = nat44_udp_config {
        if nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && ipv4.destination == config.public_address()
            && ipv4.protocol == 17
        {
            return decide_nat44_udp_hairpin(
                frame,
                snapshot,
                ingress,
                ipv4,
                config,
                nat44_udp,
                firewall_config,
                firewall,
                firewall_audit,
                firewall_validated,
                firewall_plan,
                trace,
            );
        }
        if nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && ipv4.destination == config.public_address()
            && ipv4.protocol == 6
            && nat44_tcp_config.is_none()
        {
            observe_nat_candidate_if_present(snapshot, config, nat44_udp, nat_now, ingress, trace)?;
            return nat44_udp_drop(ingress, Nat44UdpUnsupportedTransport, trace);
        }
        if ipv4.destination == config.public_address() && ipv4.protocol == 17 {
            if ingress != config.outside() {
                observe_nat_candidate_if_present(
                    snapshot, config, nat44_udp, nat_now, ingress, trace,
                )?;
                return nat44_udp_drop(ingress, Nat44UdpWrongIngress, trace);
            }
            return decide_nat44_udp_inbound(
                frame,
                snapshot,
                ingress,
                ipv4,
                config,
                nat44_udp,
                firewall_config,
                firewall,
                firewall_audit,
                firewall_validated,
                firewall_plan,
                trace,
            );
        }
    }
    if let Some(config) = nat44_tcp_config {
        if nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && ipv4.destination == config.public_address()
            && ipv4.protocol == 6
        {
            return decide_nat44_tcp_hairpin(
                frame,
                snapshot,
                ingress,
                ipv4,
                config,
                nat44_tcp,
                firewall_config,
                firewall,
                firewall_audit,
                firewall_validated,
                firewall_plan,
                trace,
            );
        }
        if nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && ipv4.destination == config.public_address()
            && ipv4.protocol == 17
            && nat44_udp_config.is_none()
        {
            observe_nat44_tcp_candidate_if_present(
                snapshot, config, nat44_tcp, nat_now, ingress, trace,
            )?;
            return nat44_tcp_drop(ingress, Nat44TcpUnsupportedTransport, trace);
        }
        if ipv4.destination == config.public_address() && ipv4.protocol == 6 {
            if ingress != config.outside() {
                observe_nat44_tcp_candidate_if_present(
                    snapshot, config, nat44_tcp, nat_now, ingress, trace,
                )?;
                return nat44_tcp_drop(ingress, Nat44TcpWrongIngress, trace);
            }
            return decide_nat44_tcp_inbound(
                frame,
                snapshot,
                ingress,
                ipv4,
                config,
                nat44_tcp,
                firewall_config,
                firewall,
                firewall_audit,
                firewall_validated,
                firewall_plan,
                trace,
            );
        }
    }
    if let Some(config) = nat44_icmp_config {
        if icmp_reply_to_public {
            return decide_nat44_icmp_inbound(
                frame,
                snapshot,
                ingress,
                ipv4,
                config,
                nat44_icmp,
                firewall_config,
                firewall,
                firewall_audit,
                firewall_validated,
                firewall_plan,
                trace,
            );
        }
    }
    if local {
        return decide_local_ipv4_with_errors(
            frame,
            snapshot,
            ingress,
            ipv4,
            icmpv4_errors,
            firewall.as_deref_mut(),
            trace,
        );
    }
    if ipv4.header_len > 20 {
        // A firewall refused every option-bearing datagram above
        // (`FIREWALL_IPV4_OPTIONS_UNSUPPORTED`), so this is the path
        // without one. Malformed options keep the drop reason; the
        // Parameter Problem disposition and counters tell them apart.
        if let Ipv4OptionCheck::Invalid { pointer } =
            ipv4_option_check(frame, snapshot, ipv4, false)
        {
            if let (Some(pointer), Some((runtime, now))) = (pointer, icmpv4_errors.as_mut()) {
                if transit_error_allowed(
                    ingress,
                    selected_route,
                    nat44_udp_config,
                    nat44_tcp_config,
                ) {
                    let disposition = decide_icmpv4_error(
                        frame,
                        snapshot,
                        ingress,
                        ipv4,
                        selected_route,
                        Icmpv4ErrorKind::ParameterProblem,
                        u32::from(pointer),
                        runtime,
                        *now,
                        trace,
                    );
                    trace.record(TraceEvent::Icmpv4ParameterProblemDisposition {
                        ingress,
                        disposition,
                    });
                }
            }
        }
        return Err(Ipv4OptionsUnsupported);
    }
    let Some(route) = selected_route else {
        if let Some(config) = firewall_config {
            // RFC 1812 §5.2.7.1 requires Destination Unreachable (Network),
            // but only for packets the policy would admit toward every
            // possible egress; anything else stays a silent drop so the error
            // never becomes a route oracle.
            let runtime = require_firewall_runtime(snapshot, config, firewall)?;
            if related_error {
                return Err(FirewallRouteUnavailable);
            }
            if route_miss_may_hit_nat_reject(
                snapshot,
                ingress,
                ipv4.source,
                ipv4.protocol,
                combined_realm_mismatch,
                nat44_udp_config,
                nat44_udp,
                nat44_tcp_config,
                nat44_tcp,
                nat44_icmp_config,
                nat44_icmp,
            ) {
                return Err(FirewallRouteUnavailable);
            }
            let validated =
                firewall_validated.expect("forward firewall packet was preflight validated");
            let packet = FirewallRouteMissPacket {
                ingress,
                source: ipv4.source.into(),
                destination: ipv4.destination.into(),
                protocol: validated.protocol,
                source_port: validated.source_port,
                destination_port: validated.destination_port,
                tcp_flags: validated.tcp_flags,
            };
            if runtime.permits_route_miss(config, packet).is_none() {
                return Err(FirewallRouteUnavailable);
            }
        }
        if let Some((runtime, now)) = icmpv4_errors.as_mut() {
            let disposition = decide_icmpv4_error(
                frame,
                snapshot,
                ingress,
                ipv4,
                None,
                Icmpv4ErrorKind::DestinationUnreachableNetwork,
                0,
                runtime,
                *now,
                trace,
            );
            trace.record(TraceEvent::Icmpv4DestinationUnreachableDisposition {
                ingress,
                disposition,
            });
        }
        return Err(RouteMiss);
    };
    let icmp_nat = nat44_icmp_config.is_some() && ipv4.protocol == 1;
    if combined_realm_mismatch && (matches!(ipv4.protocol, 6 | 17) || icmp_nat) {
        let crosses_mismatched_realm = nat44_udp_config.is_some_and(|config| {
            (nat_inside(snapshot, ingress, ipv4.source, config.inside())
                && route.egress() == config.outside())
                || (ingress == config.outside() && route.egress() == config.inside())
        }) || nat44_tcp_config.is_some_and(|config| {
            (nat_inside(snapshot, ingress, ipv4.source, config.inside())
                && route.egress() == config.outside())
                || (ingress == config.outside() && route.egress() == config.inside())
        });
        if crosses_mismatched_realm {
            return reject_combined_realm_mismatch(ingress, nat44_udp, nat44_tcp, trace);
        }
    }
    let crosses_external_to_internal = nat44_udp_config
        .is_some_and(|config| ingress == config.outside() && route.egress() == config.inside())
        || nat44_tcp_config
            .is_some_and(|config| ingress == config.outside() && route.egress() == config.inside());
    if crosses_external_to_internal {
        return Err(Nat44ExternalToInternalBypass);
    }
    let crosses_internal_to_external = nat44_udp_config.is_some_and(|config| {
        nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && route.egress() == config.outside()
    }) || nat44_tcp_config.is_some_and(|config| {
        nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && route.egress() == config.outside()
    });
    if crosses_internal_to_external && !matches!(ipv4.protocol, 6 | 17) && !icmp_nat {
        return Err(if nat44_udp_config.is_some() {
            Nat44UdpUnsupportedTransport
        } else {
            Nat44TcpUnsupportedTransport
        });
    }
    // The router's own packets (from the kernel's interface) go through the forward
    // firewall like a host's from a port: rules name that interface `rt-default`.
    if let Some(config) = firewall_config {
        if let Some(udp_config) = nat44_udp_config {
            if nat_inside(snapshot, ingress, ipv4.source, udp_config.inside())
                && route.egress() == udp_config.outside()
                && ipv4.protocol == 17
            {
                let _ = require_nat44_udp_runtime(snapshot, udp_config, nat44_udp, ingress, trace)?;
            }
        }
        if let Some(tcp_config) = nat44_tcp_config {
            if nat_inside(snapshot, ingress, ipv4.source, tcp_config.inside())
                && route.egress() == tcp_config.outside()
                && ipv4.protocol == 6
            {
                let _ = require_nat44_tcp_runtime(snapshot, tcp_config, nat44_tcp, ingress, trace)?;
            }
        }
        if let Some(icmp_config) = nat44_icmp_config {
            if nat_inside(snapshot, ingress, ipv4.source, icmp_config.inside())
                && route.egress() == icmp_config.outside()
                && ipv4.protocol == 1
            {
                let _ =
                    require_nat44_icmp_runtime(snapshot, icmp_config, nat44_icmp, ingress, trace)?;
            }
        }
        let runtime = require_firewall_runtime(snapshot, config, firewall)?;
        if related_error {
            // The quoted packet went the other way: in from the error's egress.
            let quoted = quoted_icmpv4_flow(frame, ipv4, route.egress(), ingress)?;
            runtime
                .inspect_related_packet(quoted, true, nat_now.0)
                .map_err(|error| match error {
                    FirewallRelatedIcmpv4Error::ClockRegression => FirewallClockRegression,
                    _ => FirewallRelatedIcmpv4StateMiss,
                })?;
        } else {
            *firewall_plan = Some(plan_forward_firewall(
                frame,
                snapshot,
                ingress,
                ipv4,
                route,
                firewall_validated.expect("forward firewall packet was preflight validated"),
                config,
                runtime,
                firewall_audit,
                icmpv4_errors,
                nat_now,
                trace,
            )?);
        }
    }
    // The router's own packets are not forwarded: their TTL stays.
    let hop = u8::from(!snapshot.is_kernel_ingress(ingress));
    if ipv4.ttl <= hop {
        if let Some((runtime, now)) = icmpv4_errors.as_mut() {
            let disposition = decide_icmpv4_error(
                frame,
                snapshot,
                ingress,
                ipv4,
                Some(route),
                Icmpv4ErrorKind::TimeExceededTtl,
                0,
                runtime,
                *now,
                trace,
            );
            trace.record(TraceEvent::Icmpv4TimeExceededDisposition {
                ingress,
                disposition,
            });
        }
        return Err(Ipv4TtlExpired);
    }
    let target = route.next_hop().unwrap_or(ipv4.destination);
    let interface = snapshot.interface(route.egress()).ok_or(InterfaceMiss)?;
    let static_neighbor = snapshot.static_neighbor(route.egress(), target);
    let destination_mac = if let Some(neighbor) = static_neighbor {
        neighbor.mac
    } else if snapshot.wraps_frames(route.egress()) {
        // A tunnel, PPPoE session or WireGuard interface has no neighbors: the
        // Ethernet header is replaced when the packet is wrapped.
        crate::MacAddress([0; 6])
    } else if snapshot.is_unreachable_neighbor(route.egress(), target) {
        // The control side gave up resolving it: Host Unreachable, and no new
        // resolve request until it tries again.
        if let Some((runtime, now)) = icmpv4_errors.as_mut() {
            let disposition = decide_icmpv4_error(
                frame,
                snapshot,
                ingress,
                ipv4,
                Some(route),
                Icmpv4ErrorKind::DestinationUnreachableHost,
                0,
                runtime,
                *now,
                trace,
            );
            trace.record(TraceEvent::Icmpv4DestinationUnreachableDisposition {
                ingress,
                disposition,
            });
        }
        return Err(NeighborUnresolved);
    } else {
        // No resolution runtime: the control side resolves (FE/CE split).
        trace.record(TraceEvent::NeighborMissing {
            egress: route.egress(),
            target,
        });
        return Err(NeighborUnresolved);
    };
    let ttl_offset = ipv4
        .header_offset
        .checked_add(8)
        .ok_or(Ipv4HeaderLengthExceedsPacket)?;
    let checksum_offset = ipv4
        .header_offset
        .checked_add(10)
        .ok_or(Ipv4HeaderLengthExceedsPacket)?;
    let checksum_end = checksum_offset
        .checked_add(2)
        .ok_or(Ipv4HeaderLengthExceedsPacket)?;
    trace.record(TraceEvent::Routed {
        egress: route.egress(),
        neighbor_target: target,
    });
    let forwarding = Ipv4RewriteDecision {
        egress: route.egress(),
        source_mac: interface.mac.0,
        destination_mac: destination_mac.0,
        ttl_offset,
        checksum_offset,
        checksum_end,
        old_ttl_protocol: u16::from_be_bytes([ipv4.ttl, ipv4.protocol]),
        new_ttl_protocol: u16::from_be_bytes([ipv4.ttl - hop, ipv4.protocol]),
        old_checksum: ipv4.checksum,
    };
    if let Some(config) = nat44_icmp_config {
        if nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && route.egress() == config.outside()
            && ipv4.protocol == 1
        {
            return decide_nat44_icmp_outbound(
                frame,
                snapshot,
                ingress,
                ipv4,
                forwarding,
                config,
                nat44_icmp,
                firewall_config.is_some(),
                nat_now,
                trace,
            );
        }
    }
    if let Some(config) = nat44_udp_config {
        if nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && route.egress() == config.outside()
            && (ipv4.protocol == 17 || (ipv4.protocol == 6 && nat44_tcp_config.is_none()))
        {
            return decide_nat44_udp_outbound(
                frame,
                snapshot,
                ingress,
                ipv4,
                forwarding,
                config,
                nat44_udp,
                firewall_config.is_some(),
                snapshot.now,
                trace,
            );
        }
    }
    if let Some(config) = nat44_tcp_config {
        if nat_inside(snapshot, ingress, ipv4.source, config.inside())
            && route.egress() == config.outside()
            && (ipv4.protocol == 6 || (ipv4.protocol == 17 && nat44_udp_config.is_none()))
        {
            return decide_nat44_tcp_outbound(
                frame,
                snapshot,
                ingress,
                ipv4,
                forwarding,
                config,
                nat44_tcp,
                firewall_config.is_some(),
                nat_now,
                trace,
            );
        }
    }
    let crosses_udp_only = nat44_tcp_config.is_none()
        && ipv4.protocol == 6
        && nat44_udp_config.is_some_and(|config| {
            nat_inside(snapshot, ingress, ipv4.source, config.inside())
                && route.egress() == config.outside()
        });
    let crosses_tcp_only = nat44_udp_config.is_none()
        && ipv4.protocol == 17
        && nat44_tcp_config.is_some_and(|config| {
            nat_inside(snapshot, ingress, ipv4.source, config.inside())
                && route.egress() == config.outside()
        });
    if crosses_tcp_only {
        return nat44_tcp_drop(ingress, Nat44TcpUnsupportedTransport, trace);
    }
    if crosses_udp_only {
        return nat44_udp_drop(ingress, Nat44UdpUnsupportedTransport, trace);
    }
    Ok(PacketDecision::Ipv4(forwarding))
}

/// ICMPv4 error messages NAT44 translates (RFC 5508 REQ-10; RFC 792 and
/// RFC 1812 §§4.3.2, 5.2.7 for the codes).
///
/// - Destination Unreachable (Type 3, REQ-10 a.1): codes 0–4, 6, 7, and
///   9–15. Code 5 (Source Route Failed) is excluded because NAT44 translates
///   only packets without IPv4 options, so no translated packet can carry a
///   source route. Code 8 (Source Host Isolated) is obsolete (RFC 1812
///   §5.2.7.1: routers SHOULD NOT generate it).
/// - Time Exceeded (Type 11, REQ-10 a.2): code 0, and code 1 (Fragment
///   Reassembly) about a first fragment, from the end host only.
/// - Parameter Problem (Type 12, REQ-10 b.5, MAY): codes 0–2. The pointer is
///   an offset into the quoted packet, which translation never moves.
///
/// Source Quench (Type 4) is excluded (REQ-10 c.1 SHOULD NOT; deprecated by
/// RFC 6633), and Redirect (Type 5, REQ-10 b.1 MAY) is excluded because a
/// redirect is link-local advice that must never cross the NAT.
pub(crate) const fn nat44_icmpv4_error_supported(icmp_type: u8, code: u8) -> bool {
    match icmp_type {
        3 => matches!(code, 0..=4 | 6 | 7 | 9..=15),
        11 => code <= 1,
        12 => code <= 2,
        _ => false,
    }
}

/// Whether only the quoted destination host itself generates this error:
/// Protocol Unreachable and Port Unreachable (RFC 1812 §5.2.7.1, RFC 792)
/// report the absence of a transport or port at the destination host, and
/// Time Exceeded code 1 that the host reassembling the datagram gave up,
/// never a condition on the path.
///
/// As a local policy ("unless explicitly overridden by local policy", RFC
/// 5508 REQ-4 and REQ-5), NAT44 translates these only when the outer source
/// is that host. Otherwise an off-path sender using its own, unspoofed
/// address could sweep public ports and tear down inside UDP flows with a
/// hard error.
pub(crate) const fn nat44_icmpv4_error_end_host_only(icmp_type: u8, code: u8) -> bool {
    (icmp_type == 3 && matches!(code, 2 | 3)) || (icmp_type == 11 && code == 1)
}

/// Type, code, and quoted protocol of an ICMPv4 message, peeked within the
/// outer IPv4 Total Length only (link padding is never a candidate byte).
fn peek_nat44_icmpv4_error(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
) -> Option<(u8, u8, Option<u8>)> {
    if ipv4.protocol != 1 {
        return None;
    }
    let ipv4_end = ipv4.header_offset.checked_add(ipv4.total_len)?;
    let icmp_offset = ipv4.header_offset.checked_add(ipv4.header_len)?;
    let type_code_end = icmp_offset.checked_add(2)?;
    if type_code_end > ipv4_end {
        return None;
    }
    let type_code = frame.get(icmp_offset..type_code_end)?;
    let quoted_protocol = icmp_offset
        .checked_add(8 + 9)
        .filter(|offset| *offset < ipv4_end)
        .and_then(|offset| frame.get(offset))
        .copied();
    Some((type_code[0], type_code[1], quoted_protocol))
}

fn is_nat44_icmpv4_candidate(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
) -> bool {
    let Some((icmp_type, code, quoted_protocol)) = peek_nat44_icmpv4_error(frame, ipv4) else {
        return false;
    };
    if !nat44_icmpv4_error_supported(icmp_type, code) {
        return false;
    }

    let udp_enabled = nat44_udp_config.is_some_and(|config| {
        config.policy().icmpv4_errors().translates_external()
            && ipv4.destination == config.public_address()
    });
    let tcp_enabled = nat44_tcp_config.is_some_and(|config| {
        config.policy().icmpv4_errors().translates_external()
            && ipv4.destination == config.public_address()
    });
    let icmp_enabled = nat44_icmp_config.is_some_and(|config| {
        config.policy().icmpv4_errors().translates_external()
            && ipv4.destination == config.public_address()
    });
    match quoted_protocol {
        Some(17) => udp_enabled,
        Some(6) => tcp_enabled,
        Some(1) if nat44_icmp_config.is_some() => icmp_enabled,
        Some(_) | None => udp_enabled || tcp_enabled || icmp_enabled,
    }
}

#[derive(Clone, Copy)]
struct ParsedNat44Icmpv4Quote {
    icmp_type: u8,
    icmp_code: u8,
    protocol: u8,
    source_address: crate::Ipv4Address,
    source_port: u16,
    destination_address: crate::Ipv4Address,
    destination_port: u16,
    inner_checksum_offset: usize,
    inner_checksum: u16,
    inner_source_offset: usize,
    inner_port_offset: usize,
    transport_checksum_offset: Option<usize>,
    transport_checksum: Option<u16>,
    icmp_checksum_offset: usize,
    icmp_checksum: u16,
    /// ICMP type of a quoted ICMP query (N5); `None` for UDP and TCP. A
    /// quoted query's identifier is both `source_port` and
    /// `destination_port`, at `inner_port_offset`, and its ICMP checksum is
    /// the transport checksum (no pseudo-header).
    query_type: Option<u8>,
}

impl ParsedNat44Icmpv4Quote {
    /// Firewall pseudo-ports of the quoted packet with the identifier (or
    /// ports) replaced by `source_port` and `destination_port`.
    fn firewall_ports(self, source_port: u16, destination_port: u16) -> (u16, u16) {
        match self.query_type {
            Some(query_type) => {
                let identifier = if nat44_icmp_query::is_query_request(query_type) {
                    source_port
                } else {
                    destination_port
                };
                nat44_icmp_query::firewall_ports(query_type, identifier)
                    .expect("only quoted queries are translated")
            }
            None => (source_port, destination_port),
        }
    }
}

/// Whether a quoted remote names one of the router's own IPv4 addresses,
/// including the NAT public address. Only hairpinned packets create NAT
/// state with such a remote.
fn quoted_remote_is_local(snapshot: &ForwardingSnapshot<'_>, remote: crate::Ipv4Address) -> bool {
    snapshot.is_local_ipv4(remote)
}

fn nat44_udp_icmpv4_lookup_reason(error: Nat44UdpPlanError) -> DropReason {
    match error {
        Nat44UdpPlanError::MappingMiss => Nat44UdpMappingMiss,
        Nat44UdpPlanError::FilterDenied => Nat44UdpFilterDenied,
        Nat44UdpPlanError::ClockRegression => Nat44UdpClockRegression,
        Nat44UdpPlanError::MappingFull
        | Nat44UdpPlanError::PeerFull
        | Nat44UdpPlanError::PortExhausted
        | Nat44UdpPlanError::HostQuotaExceeded
        | Nat44UdpPlanError::HostPeerQuotaExceeded
        | Nat44UdpPlanError::GenerationExhausted
        | Nat44UdpPlanError::StateRevisionExhausted => {
            unreachable!("read-only ICMP lookup cannot exhaust state")
        }
        Nat44UdpPlanError::IndexCorrupt => Nat44UdpConfigMismatch,
    }
}

fn nat44_tcp_icmpv4_lookup_reason(error: Nat44TcpPlanError) -> DropReason {
    match error {
        Nat44TcpPlanError::MappingMiss => Nat44TcpMappingMiss,
        Nat44TcpPlanError::SessionMiss => Nat44TcpSessionMiss,
        Nat44TcpPlanError::ClockRegression => Nat44TcpClockRegression,
        Nat44TcpPlanError::InvalidInitialFlags
        | Nat44TcpPlanError::MappingFull
        | Nat44TcpPlanError::SessionFull
        | Nat44TcpPlanError::PortExhausted
        | Nat44TcpPlanError::InboundRemoteQuotaExceeded
        | Nat44TcpPlanError::HostQuotaExceeded
        | Nat44TcpPlanError::HostSessionQuotaExceeded => {
            unreachable!("read-only ICMP lookup cannot create state")
        }
        Nat44TcpPlanError::IndexCorrupt
        | Nat44TcpPlanError::GenerationExhausted
        | Nat44TcpPlanError::StateRevisionExhausted => Nat44TcpConfigMismatch,
    }
}

/// Read-only firewall RELATED check of one quoted flow, with audit.
///
/// `either_direction` selects
/// [`FirewallRuntime::inspect_related_icmpv4_either_direction`] (the quoted
/// packet was received by the error's sender) instead of the direct-only
/// [`FirewallRuntime::inspect_related_icmpv4`] (the quoted packet was sent
/// by the inside host the error is delivered to).
fn inspect_nat44_icmpv4_related<T: TraceSink>(
    runtime: &FirewallRuntime<'_>,
    firewall_audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    packet: FirewallPacket,
    either_direction: bool,
    ingress: IfId,
    now: MonotonicMillis,
    trace: &mut T,
) -> Result<(), DropReason> {
    // The NAT44 paths quote IPv4 packets only.
    let (Some(source), Some(destination)) = (packet.source.ipv4(), packet.destination.ipv4())
    else {
        return Err(DropReason::FirewallRelatedIcmpv4Unsupported);
    };
    let flow = FirewallRelatedIcmpv4Flow::new(
        packet.ingress,
        packet.egress,
        source,
        destination,
        packet.protocol,
        packet.source_port,
        packet.destination_port,
    );
    // A quoted ICMP query reply is RELATED only as the reverse of a flow.
    let flow = if packet.protocol == FirewallProtocol::Icmp
        && packet.tcp_flags & crate::firewall::FIREWALL_ICMP_REPLY != 0
    {
        flow.with_icmp_query_reply()
    } else {
        flow
    };
    let result = if either_direction {
        runtime.inspect_related_icmpv4_either_direction(flow, now.0)
    } else {
        runtime.inspect_related_icmpv4(flow, now.0)
    };
    match result {
        Ok(rule_id) => {
            if let Some(audit) = firewall_audit.as_deref_mut() {
                audit.record(
                    packet,
                    FirewallDisposition {
                        verdict: FirewallVerdict::Allow,
                        class: FirewallConnectionClass::Related,
                        source: FirewallPolicySource::Rule(rule_id),
                        matched_action: Some(FirewallAction::AllowStateful),
                        failure: None,
                    },
                );
            }
            Ok(())
        }
        Err(FirewallRelatedIcmpv4Error::StateMiss) => {
            if let Some(audit) = firewall_audit.as_deref_mut() {
                audit.record(
                    packet,
                    FirewallDisposition {
                        verdict: FirewallVerdict::Drop,
                        class: FirewallConnectionClass::Related,
                        source: FirewallPolicySource::Default,
                        matched_action: None,
                        failure: None,
                    },
                );
            }
            Err(trace_nat44_icmpv4_drop(
                ingress,
                FirewallRelatedIcmpv4StateMiss,
                trace,
            ))
        }
        Err(FirewallRelatedIcmpv4Error::ClockRegression) => Err(trace_nat44_icmpv4_drop(
            ingress,
            FirewallClockRegression,
            trace,
        )),
    }
}

/// Static or fresh dynamic neighbor toward `target` on `egress`. A miss
/// schedules ARP like an ordinary forwarded packet and reports
/// `NeighborUnresolved`.
fn resolve_nat44_icmpv4_next_hop<T: TraceSink>(
    snapshot: &ForwardingSnapshot<'_>,
    egress: IfId,
    target: crate::Ipv4Address,
    trace: &mut T,
) -> Result<(Interface, crate::MacAddress), DropReason> {
    let interface = *snapshot.interface(egress).ok_or(InterfaceMiss)?;
    let destination_mac = if let Some(neighbor) = snapshot.static_neighbor(egress, target) {
        neighbor.mac
    } else if snapshot.wraps_frames(egress) {
        crate::MacAddress([0; 6])
    } else {
        return Err(NeighborUnresolved);
    };
    trace.record(TraceEvent::Routed {
        egress,
        neighbor_target: target,
    });
    Ok((interface, destination_mac))
}

#[allow(clippy::too_many_arguments)]
fn decide_nat44_icmpv4_frag_needed<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    outer: packet::ValidatedIpv4,
    icmpv4_errors: &mut Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
    nat44_icmp: &mut Option<&mut Nat44IcmpRuntime<'_>>,
    now: MonotonicMillis,
    combined_realm_mismatch: bool,
    related_firewall: Option<&mut FirewallRuntime<'_>>,
    firewall_audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    let quote = parse_nat44_icmpv4_error(frame, outer)
        .map_err(|reason| trace_nat44_icmpv4_drop(ingress, reason, trace))?;
    if !icmp_error_source_is_host(snapshot, outer.source) || snapshot.is_local_ipv4(outer.source) {
        return nat44_icmpv4_drop(ingress, Nat44Icmpv4SourceForbidden, trace);
    }
    if nat44_icmpv4_error_end_host_only(quote.icmp_type, quote.icmp_code)
        && outer.source != quote.destination_address
    {
        return nat44_icmpv4_drop(ingress, Nat44Icmpv4EndHostSourceMismatch, trace);
    }

    let (inside, outside, internal_address, internal_port) = match quote.protocol {
        17 => {
            let Some(config) = nat44_udp_config else {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedProtocolUnsupported, trace);
            };
            if !config.policy().icmpv4_errors().translates_external()
                || outer.destination != config.public_address()
                || quote.source_address != config.public_address()
            {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedPublicSourceMismatch, trace);
            }
            // A quoted remote naming a router address can only match state
            // the hairpin outbound half created (remote = the public
            // address). An outside error must never reach it.
            if quoted_remote_is_local(snapshot, quote.destination_address) {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedRemoteLocal, trace);
            }
            if combined_realm_mismatch {
                return nat44_icmpv4_drop(ingress, Nat44CombinedRealmMismatch, trace);
            }
            if ingress != config.outside() {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4WrongIngress, trace);
            }
            if snapshot
                .route_lookup(outer.source)
                .is_none_or(|reverse| reverse.egress() != config.outside())
            {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4SourceForbidden, trace);
            }
            if !config.authority_matches(snapshot) {
                return nat44_icmpv4_drop(ingress, Nat44UdpConfigMismatch, trace);
            }
            let Some(runtime) = nat44_udp.as_deref() else {
                return nat44_icmpv4_drop(ingress, Nat44UdpRuntimeUnavailable, trace);
            };
            if runtime.config() != *config {
                return nat44_icmpv4_drop(ingress, Nat44UdpConfigMismatch, trace);
            }
            let lookup = runtime
                .inspect_icmpv4(
                    quote.source_port,
                    quote.destination_address,
                    quote.destination_port,
                    now.0,
                )
                .map_err(|error| {
                    trace_nat44_icmpv4_drop(ingress, nat44_udp_icmpv4_lookup_reason(error), trace)
                })?;
            (
                config.inside(),
                config.outside(),
                lookup.internal_address(),
                lookup.internal_port(),
            )
        }
        6 => {
            let Some(config) = nat44_tcp_config else {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedProtocolUnsupported, trace);
            };
            if !config.policy().icmpv4_errors().translates_external()
                || outer.destination != config.public_address()
                || quote.source_address != config.public_address()
            {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedPublicSourceMismatch, trace);
            }
            // A quoted remote naming a router address can only match state
            // the hairpin outbound half created (remote = the public
            // address). An outside error must never reach it.
            if quoted_remote_is_local(snapshot, quote.destination_address) {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedRemoteLocal, trace);
            }
            if combined_realm_mismatch {
                return nat44_icmpv4_drop(ingress, Nat44CombinedRealmMismatch, trace);
            }
            if ingress != config.outside() {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4WrongIngress, trace);
            }
            if snapshot
                .route_lookup(outer.source)
                .is_none_or(|reverse| reverse.egress() != config.outside())
            {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4SourceForbidden, trace);
            }
            if !config.authority_matches(snapshot) {
                return nat44_icmpv4_drop(ingress, Nat44TcpConfigMismatch, trace);
            }
            let Some(runtime) = nat44_tcp.as_deref() else {
                return nat44_icmpv4_drop(ingress, Nat44TcpRuntimeUnavailable, trace);
            };
            if runtime.config() != *config {
                return nat44_icmpv4_drop(ingress, Nat44TcpConfigMismatch, trace);
            }
            let lookup = runtime
                .inspect_icmpv4(
                    quote.source_port,
                    quote.destination_address,
                    quote.destination_port,
                    now.0,
                )
                .map_err(|error| {
                    trace_nat44_icmpv4_drop(ingress, nat44_tcp_icmpv4_lookup_reason(error), trace)
                })?;
            (
                config.inside(),
                config.outside(),
                lookup.internal_address(),
                lookup.internal_port(),
            )
        }
        // A quoted ICMP query (N5): the request the NAT sent from the public
        // address with a public identifier (RFC 5508 REQ-4 with the query
        // identifier as the "port", §3.1).
        1 => {
            let Some(config) = nat44_icmp_config else {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedProtocolUnsupported, trace);
            };
            if !quote
                .query_type
                .is_some_and(nat44_icmp_query::is_query_request)
            {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedProtocolUnsupported, trace);
            }
            if !config.policy().icmpv4_errors().translates_external()
                || outer.destination != config.public_address()
                || quote.source_address != config.public_address()
            {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedPublicSourceMismatch, trace);
            }
            if quoted_remote_is_local(snapshot, quote.destination_address) {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedRemoteLocal, trace);
            }
            if combined_realm_mismatch {
                return nat44_icmpv4_drop(ingress, Nat44CombinedRealmMismatch, trace);
            }
            if ingress != config.outside() {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4WrongIngress, trace);
            }
            if snapshot
                .route_lookup(outer.source)
                .is_none_or(|reverse| reverse.egress() != config.outside())
            {
                return nat44_icmpv4_drop(ingress, Nat44Icmpv4SourceForbidden, trace);
            }
            if !config.authority_matches(snapshot) {
                return nat44_icmpv4_drop(ingress, Nat44IcmpConfigMismatch, trace);
            }
            let Some(runtime) = nat44_icmp.as_deref() else {
                return nat44_icmpv4_drop(ingress, Nat44IcmpRuntimeUnavailable, trace);
            };
            if runtime.config() != *config {
                return nat44_icmpv4_drop(ingress, Nat44IcmpConfigMismatch, trace);
            }
            let lookup = runtime
                .inspect_error_quote(quote.source_port, quote.destination_address, now.0)
                .map_err(|error| {
                    trace_nat44_icmpv4_drop(
                        ingress,
                        nat44_icmp_query::nat44_icmp_error_lookup_reason(error),
                        trace,
                    )
                })?;
            (
                config.inside(),
                config.outside(),
                lookup.internal_address(),
                lookup.internal_port(),
            )
        }
        _ => {
            return nat44_icmpv4_drop(ingress, Nat44Icmpv4QuotedProtocolUnsupported, trace);
        }
    };

    // An error about the router's own packet goes to its host, out of the kernel's
    // interface, which is where that packet came in.
    let kernel = snapshot
        .is_local_ipv4(internal_address)
        .then(|| snapshot.kernel_interface_of(snapshot))
        .flatten();
    // Forwarded to an inside host it goes one hop on; to the router's own host it
    // is not forwarded, so its TTL does not matter.
    if kernel.is_none() && outer.ttl <= 1 {
        return nat44_icmpv4_drop(ingress, Nat44Icmpv4OuterTtlExpired, trace);
    }
    if let Some(runtime) = related_firewall.as_deref() {
        let protocol = FirewallProtocol::from_ipv4(quote.protocol)
            .expect("the NAT ICMPv4 parser accepts only ICMP, UDP, and TCP quotes");
        let (source_port, destination_port) =
            quote.firewall_ports(internal_port, quote.destination_port);
        let packet = FirewallPacket {
            ingress: kernel.unwrap_or(inside),
            egress: outside,
            source: internal_address.into(),
            destination: quote.destination_address.into(),
            protocol,
            source_port,
            destination_port,
            tcp_flags: 0,
        };
        inspect_nat44_icmpv4_related(runtime, firewall_audit, packet, false, ingress, now, trace)?;
    }

    let route = snapshot.route_lookup(internal_address).ok_or(RouteMiss)?;
    if route.egress() != inside {
        return nat44_icmpv4_drop(ingress, Nat44Icmpv4WrongEgress, trace);
    }
    // NAT44-065: the per-inside-host limit is the last gate, after every
    // read-only authority check and before the only side effect (neighbor
    // resolution may schedule ARP), so an error that would be refused
    // anyway never spends the budget and a limited one never starts ARP.
    if let Some((runtime, errors_now)) = icmpv4_errors.as_mut() {
        if !runtime.admit_translated(internal_address, quote.destination_address, *errors_now) {
            return nat44_icmpv4_drop(ingress, Nat44Icmpv4TranslatedRateLimited, trace);
        }
    }
    let target = route.next_hop().unwrap_or(internal_address);
    let (egress, (interface, destination_mac)) = match kernel {
        Some(kernel) => {
            let interface = *snapshot.interface(kernel).ok_or(InterfaceMiss)?;
            (kernel, (interface, interface.mac))
        }
        None => (
            inside,
            resolve_nat44_icmpv4_next_hop(snapshot, inside, target, trace)?,
        ),
    };
    let mut decision = build_nat44_icmpv4_rewrite(
        outer,
        quote,
        egress,
        interface.mac.0,
        destination_mac.0,
        Nat44Icmpv4Rewrite {
            outer_source: None,
            outer_destination: Some(internal_address),
            quoted_source: Some((internal_address, internal_port)),
            quoted_destination: None,
        },
        Nat44Icmpv4Disposition::Translated {
            quoted_protocol: quote.protocol,
            internal_address,
            internal_port,
        },
    );
    // The router's host is not a hop: its TTL stays as it came (RFC 1812 5.3.1).
    if let (Some(_), PacketDecision::Nat44Icmpv4(rewrite)) = (kernel, &mut decision) {
        rewrite.outer_checksum = rfc1624_update(
            rewrite.outer_checksum,
            u16::from_be_bytes([outer.ttl.wrapping_sub(1), outer.protocol]),
            u16::from_be_bytes([outer.ttl, outer.protocol]),
        );
        rewrite.outer_ttl = outer.ttl;
    }
    Ok(decision)
}

/// Parses and validates a candidate ICMPv4 error and its quote (RFC 5508
/// REQ-3): outer IHL 5, nonfragment, valid ICMP checksum, a
/// Fragmentation Needed Next-Hop MTU of 0 or at least 68; a quoted
/// IPv4 header with a valid checksum (options skipped by IHL), reserved flag
/// and DF ignored, MF=0/offset=0, UDP, TCP or an ICMP query, and the first
/// 8 transport bytes.
/// The embedded transport checksum is located but not validated.
fn parse_nat44_icmpv4_error(
    frame: &[u8],
    outer: packet::ValidatedIpv4,
) -> Result<ParsedNat44Icmpv4Quote, DropReason> {
    if outer.header_len != 20 {
        return Err(Nat44Icmpv4OuterOptionsUnsupported);
    }
    let outer_flags =
        packet::read_u16(frame, outer.header_offset + 6).ok_or(Nat44Icmpv4HeaderTruncated)?;
    if outer_flags & 0x3fff != 0 {
        return Err(Nat44Icmpv4OuterFragmentUnsupported);
    }
    let icmp_offset = outer.header_offset + outer.header_len;
    let icmp_end = outer.header_offset + outer.total_len;
    let icmp = frame
        .get(icmp_offset..icmp_end)
        .ok_or(Nat44Icmpv4HeaderTruncated)?;
    if icmp.len() < 8 {
        return Err(Nat44Icmpv4HeaderTruncated);
    }
    if crate::internet_checksum(icmp) != 0 {
        return Err(Nat44Icmpv4ChecksumInvalid);
    }
    // A Next-Hop MTU of 1..=67 is below the IPv4 minimum every link carries
    // (RFC 791: 68 octets), so no router can report it (RFC 1191 §4: the
    // MTU of the next-hop network). Zero is a router predating RFC 1191
    // (§5, the host estimates a plateau) and stays valid.
    if icmp[0] == 3 && icmp[1] == 4 {
        let mtu = u16::from_be_bytes([icmp[6], icmp[7]]);
        if (1..68).contains(&mtu) {
            return Err(Nat44Icmpv4FragNeededMtuInvalid);
        }
    }
    let quote_offset = icmp_offset + 8;
    let quote = frame
        .get(quote_offset..icmp_end)
        .ok_or(Nat44Icmpv4QuoteTruncated)?;
    let Some(&version_ihl) = quote.first() else {
        return Err(Nat44Icmpv4QuoteTruncated);
    };
    if version_ihl >> 4 != 4 {
        return Err(Nat44Icmpv4QuotedVersionUnsupported);
    }
    let ihl_words = version_ihl & 0x0f;
    if ihl_words < 5 {
        return Err(Nat44Icmpv4QuotedIhlTooSmall);
    }
    let inner_header_len = usize::from(ihl_words) * 4;
    let inner_header = quote
        .get(..inner_header_len)
        .ok_or(Nat44Icmpv4QuotedHeaderTruncated)?;
    let inner_total_len =
        usize::from(packet::read_u16(inner_header, 2).ok_or(Nat44Icmpv4QuotedHeaderTruncated)?);
    if inner_total_len < inner_header_len + 8 {
        return Err(Nat44Icmpv4QuotedTotalLengthTooSmall);
    }
    if crate::internet_checksum(inner_header) != 0 {
        return Err(Nat44Icmpv4QuotedChecksumInvalid);
    }
    let inner_flags = packet::read_u16(inner_header, 6).ok_or(Nat44Icmpv4QuotedHeaderTruncated)?;
    let protocol = *inner_header
        .get(9)
        .ok_or(Nat44Icmpv4QuotedHeaderTruncated)?;
    // The quoted datagram must start at offset 0 so that it has its ports: whole,
    // or the first fragment of one NAT translated (RFC 5508 REQ-4 and REQ-5 with
    // NAT-FRAG); DF either way (MTU2).
    if inner_flags & 0x1fff != 0 {
        return Err(Nat44Icmpv4QuotedFragmentUnsupported);
    }
    if !matches!(protocol, 1 | 6 | 17) {
        return Err(Nat44Icmpv4QuotedProtocolUnsupported);
    }
    let source_address = crate::Ipv4Address::from_octets(
        inner_header[12..16]
            .try_into()
            .expect("validated IPv4 header contains the source address"),
    );
    let destination_address = crate::Ipv4Address::from_octets(
        inner_header[16..20]
            .try_into()
            .expect("validated IPv4 header contains the destination address"),
    );
    let transport_offset = quote_offset + inner_header_len;
    let quoted_datagram_end = quote_offset + inner_total_len.min(quote.len());
    let transport_available = quoted_datagram_end - transport_offset;
    if transport_available < 8 {
        return Err(Nat44Icmpv4QuoteTruncated);
    }
    if protocol == 1 {
        // A quoted ICMP query: type, code, checksum, identifier, sequence.
        // RFC 792 guarantees these 8 bytes; the checksum is updated
        // incrementally, so a truncated quote is still corrected exactly.
        let query_type = *frame
            .get(transport_offset)
            .ok_or(Nat44Icmpv4QuoteTruncated)?;
        let identifier =
            packet::read_u16(frame, transport_offset + 4).ok_or(Nat44Icmpv4QuoteTruncated)?;
        return Ok(ParsedNat44Icmpv4Quote {
            icmp_type: icmp[0],
            icmp_code: icmp[1],
            protocol,
            source_address,
            source_port: identifier,
            destination_address,
            destination_port: identifier,
            inner_checksum_offset: quote_offset + 10,
            inner_checksum: packet::read_u16(frame, quote_offset + 10)
                .ok_or(Nat44Icmpv4QuotedHeaderTruncated)?,
            inner_source_offset: quote_offset + 12,
            inner_port_offset: transport_offset + 4,
            transport_checksum_offset: Some(transport_offset + 2),
            transport_checksum: Some(
                packet::read_u16(frame, transport_offset + 2).ok_or(Nat44Icmpv4QuoteTruncated)?,
            ),
            icmp_checksum_offset: icmp_offset + 2,
            icmp_checksum: packet::read_u16(frame, icmp_offset + 2)
                .ok_or(Nat44Icmpv4HeaderTruncated)?,
            query_type: Some(query_type),
        });
    }
    let source_port = packet::read_u16(frame, transport_offset).ok_or(Nat44Icmpv4QuoteTruncated)?;
    let destination_port =
        packet::read_u16(frame, transport_offset + 2).ok_or(Nat44Icmpv4QuoteTruncated)?;
    let (transport_checksum_offset, transport_checksum) = if protocol == 17 {
        (
            Some(transport_offset + 6),
            Some(packet::read_u16(frame, transport_offset + 6).ok_or(Nat44Icmpv4QuoteTruncated)?),
        )
    } else if transport_available == 17 {
        return Err(Nat44Icmpv4TcpChecksumPartial);
    } else if transport_available >= 18 {
        (
            Some(transport_offset + 16),
            Some(
                packet::read_u16(frame, transport_offset + 16)
                    .ok_or(Nat44Icmpv4TcpChecksumPartial)?,
            ),
        )
    } else {
        (None, None)
    };
    Ok(ParsedNat44Icmpv4Quote {
        icmp_type: icmp[0],
        icmp_code: icmp[1],
        protocol,
        source_address,
        source_port,
        destination_address,
        destination_port,
        inner_checksum_offset: quote_offset + 10,
        inner_checksum: packet::read_u16(frame, quote_offset + 10)
            .ok_or(Nat44Icmpv4QuotedHeaderTruncated)?,
        inner_source_offset: quote_offset + 12,
        inner_port_offset: transport_offset,
        transport_checksum_offset,
        transport_checksum,
        icmp_checksum_offset: icmp_offset + 2,
        icmp_checksum: packet::read_u16(frame, icmp_offset + 2)
            .ok_or(Nat44Icmpv4HeaderTruncated)?,
        query_type: None,
    })
}

/// Address/port replacements of one ICMPv4 error translation; `None` keeps
/// the received value.
#[derive(Clone, Copy)]
struct Nat44Icmpv4Rewrite {
    outer_source: Option<crate::Ipv4Address>,
    outer_destination: Option<crate::Ipv4Address>,
    quoted_source: Option<(crate::Ipv4Address, u16)>,
    quoted_destination: Option<(crate::Ipv4Address, u16)>,
}

fn address_words(address: crate::Ipv4Address) -> [u16; 2] {
    let octets = address.octets();
    [
        u16::from_be_bytes([octets[0], octets[1]]),
        u16::from_be_bytes([octets[2], octets[3]]),
    ]
}

/// RFC 1624 update of `checksum` for one replaced IPv4 address.
fn rfc1624_update_address(checksum: u16, old: crate::Ipv4Address, new: crate::Ipv4Address) -> u16 {
    let [old_high, old_low] = address_words(old);
    let [new_high, new_low] = address_words(new);
    rfc1624_update(
        rfc1624_update(checksum, old_high, new_high),
        old_low,
        new_low,
    )
}

/// Builds the in-place rewrite of a validated ICMPv4 error: Ethernet, outer
/// TTL decrement and addresses, quoted addresses and ports, and the outer
/// IPv4, quoted IPv4, quoted transport (within the quoted Total Length only,
/// UDP zero preserved), and ICMP checksums, all by RFC 1624 incremental
/// update. The work is a fixed number of word updates (NAT44-019C).
fn build_nat44_icmpv4_rewrite(
    outer: packet::ValidatedIpv4,
    quote: ParsedNat44Icmpv4Quote,
    egress: IfId,
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
    rewrite: Nat44Icmpv4Rewrite,
    disposition: Nat44Icmpv4Disposition,
) -> PacketDecision {
    let outer_source = rewrite.outer_source.unwrap_or(outer.source);
    let outer_destination = rewrite.outer_destination.unwrap_or(outer.destination);
    let (quoted_source, quoted_source_port) = rewrite
        .quoted_source
        .unwrap_or((quote.source_address, quote.source_port));
    let (quoted_destination, quoted_destination_port) = rewrite
        .quoted_destination
        .unwrap_or((quote.destination_address, quote.destination_port));
    let source_changed = rewrite.quoted_source.is_some();
    let destination_changed = rewrite.quoted_destination.is_some();
    // A quoted ICMP query has one identifier field, rewritten from the
    // changed side's "port".
    let icmp_query = quote.query_type.is_some();
    let new_identifier = if source_changed {
        quoted_source_port
    } else if destination_changed {
        quoted_destination_port
    } else {
        quote.source_port
    };

    let mut inner_checksum = quote.inner_checksum;
    if source_changed {
        inner_checksum =
            rfc1624_update_address(inner_checksum, quote.source_address, quoted_source);
    }
    if destination_changed {
        inner_checksum = rfc1624_update_address(
            inner_checksum,
            quote.destination_address,
            quoted_destination,
        );
    }
    let transport_checksum = quote.transport_checksum.map(|checksum| {
        if icmp_query {
            // ICMP has no pseudo-header: only the identifier is covered.
            return rfc1624_update(checksum, quote.source_port, new_identifier);
        }
        if quote.protocol == 17 && checksum == 0 {
            return 0;
        }
        let mut updated = checksum;
        if source_changed {
            updated = rfc1624_update_address(updated, quote.source_address, quoted_source);
            updated = rfc1624_update(updated, quote.source_port, quoted_source_port);
        }
        if destination_changed {
            updated =
                rfc1624_update_address(updated, quote.destination_address, quoted_destination);
            updated = rfc1624_update(updated, quote.destination_port, quoted_destination_port);
        }
        if quote.protocol == 17 && updated == 0 {
            0xffff
        } else {
            updated
        }
    });
    let mut icmp_checksum =
        rfc1624_update(quote.icmp_checksum, quote.inner_checksum, inner_checksum);
    if source_changed {
        icmp_checksum = rfc1624_update_address(icmp_checksum, quote.source_address, quoted_source);
        if !icmp_query {
            icmp_checksum = rfc1624_update(icmp_checksum, quote.source_port, quoted_source_port);
        }
    }
    if destination_changed {
        icmp_checksum =
            rfc1624_update_address(icmp_checksum, quote.destination_address, quoted_destination);
        if !icmp_query {
            icmp_checksum = rfc1624_update(
                icmp_checksum,
                quote.destination_port,
                quoted_destination_port,
            );
        }
    }
    if icmp_query {
        icmp_checksum = rfc1624_update(icmp_checksum, quote.source_port, new_identifier);
    }
    if let (Some(old), Some(new)) = (quote.transport_checksum, transport_checksum) {
        icmp_checksum = rfc1624_update(icmp_checksum, old, new);
    }

    let mut outer_checksum = rfc1624_update(
        outer.checksum,
        u16::from_be_bytes([outer.ttl, outer.protocol]),
        u16::from_be_bytes([outer.ttl.wrapping_sub(1), outer.protocol]),
    );
    if rewrite.outer_source.is_some() {
        outer_checksum = rfc1624_update_address(outer_checksum, outer.source, outer_source);
    }
    if rewrite.outer_destination.is_some() {
        outer_checksum =
            rfc1624_update_address(outer_checksum, outer.destination, outer_destination);
    }
    PacketDecision::Nat44Icmpv4(Nat44Icmpv4RewriteDecision {
        egress,
        source_mac,
        destination_mac,
        outer_ttl_offset: outer.header_offset + 8,
        // Only a forwarded error is rewritten with this; one to the router's host
        // (which may come with TTL 0) gets its TTL back above.
        outer_ttl: outer.ttl.wrapping_sub(1),
        outer_checksum_offset: outer.header_offset + 10,
        outer_source_offset: outer.header_offset + 12,
        inner_checksum_offset: quote.inner_checksum_offset,
        inner_source_offset: quote.inner_source_offset,
        inner_port_offset: quote.inner_port_offset,
        transport_checksum_offset: quote.transport_checksum_offset,
        icmp_checksum_offset: quote.icmp_checksum_offset,
        outer_source: outer_source.octets(),
        outer_destination: outer_destination.octets(),
        inner_source: quoted_source.octets(),
        inner_destination: quoted_destination.octets(),
        inner_source_port: if icmp_query {
            new_identifier
        } else {
            quoted_source_port
        },
        inner_destination_port: quoted_destination_port,
        inner_identifier_only: icmp_query,
        outer_checksum,
        inner_checksum,
        transport_checksum,
        icmp_checksum,
        disposition,
    })
}

fn trace_nat44_icmpv4_drop<T: TraceSink>(
    ingress: IfId,
    reason: DropReason,
    trace: &mut T,
) -> DropReason {
    trace.record(TraceEvent::Nat44Icmpv4 {
        ingress,
        disposition: Nat44Icmpv4Disposition::Rejected { reason },
    });
    reason
}

#[allow(clippy::too_many_arguments)]
fn observe_combined_nat_security_time<T: TraceSink>(
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    validated: ValidatedFirewallTransport,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
    nat44_icmp: &mut Option<&mut Nat44IcmpRuntime<'_>>,
    now: MonotonicMillis,
    trace: &mut T,
) -> Result<(), DropReason> {
    match validated.protocol {
        FirewallProtocol::Icmp => {
            let Some(config) = nat44_icmp_config else {
                return Ok(());
            };
            if !nat_inside(snapshot, ingress, ipv4.source, config.inside())
                && ipv4.destination != config.public_address()
            {
                return Ok(());
            }
            observe_nat44_icmp_security_time(snapshot, config, nat44_icmp, ingress, now, trace)?;
        }
        // An IPv4 packet is never ICMPv6.
        FirewallProtocol::Icmpv6 => {}
        FirewallProtocol::Udp => {
            let Some(config) = nat44_udp_config else {
                return Ok(());
            };
            if !nat_inside(snapshot, ingress, ipv4.source, config.inside())
                && ipv4.destination != config.public_address()
            {
                return Ok(());
            }
            let runtime = require_nat44_udp_runtime(snapshot, config, nat44_udp, ingress, trace)?;
            if let Err(error) = runtime.observe_now(now.0) {
                let (reason, disposition) = nat44_udp_plan_error(error);
                trace.record(TraceEvent::Nat44Udp {
                    ingress,
                    disposition,
                });
                return Err(reason);
            }
        }
        FirewallProtocol::Tcp => {
            let Some(config) = nat44_tcp_config else {
                return Ok(());
            };
            if !nat_inside(snapshot, ingress, ipv4.source, config.inside())
                && ipv4.destination != config.public_address()
            {
                return Ok(());
            }
            let runtime = require_nat44_tcp_runtime(snapshot, config, nat44_tcp, ingress, trace)?;
            if let Err(error) = runtime.observe_now(now.0) {
                let (reason, disposition) = nat44_tcp_plan_error(error);
                trace.record(TraceEvent::Nat44Tcp {
                    ingress,
                    disposition,
                });
                return Err(reason);
            }
        }
    }
    Ok(())
}

/// The forward firewall's first look at a datagram it judges: its transport
/// header, then the clock. Counts an invalid one.
fn observe_forward_firewall(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
    runtime: &mut FirewallRuntime<'_>,
    now: MonotonicMillis,
) -> Result<ValidatedFirewallTransport, DropReason> {
    let validated = match validate_firewall_transport(frame, ipv4) {
        Ok(validated) => validated,
        Err(reason) => {
            runtime.record_invalid_packet();
            return Err(reason);
        }
    };
    if let Err(error) = runtime.observe_attempt(now.0) {
        return Err(match error {
            FirewallPlanError::ClockRegression => FirewallClockRegression,
            FirewallPlanError::RuleDenied(_)
            | FirewallPlanError::DefaultDenied
            | FirewallPlanError::InvalidInitialTcp(_)
            | FirewallPlanError::InvalidInitialIcmp(_)
            | FirewallPlanError::StateFull(_) => {
                unreachable!("clock observation only reports regression")
            }
        });
    }
    Ok(validated)
}

/// Plans a forwarded datagram with the forward firewall. A refusal by a rule
/// or the default gets an administratively prohibited error (RFC 1812
/// §5.2.7.1 Code 13, off unless `admin-prohibited = true`, ICMP-ERR) quoting
/// the datagram as received, before any translation.
#[allow(clippy::too_many_arguments)]
fn plan_forward_firewall<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    route: Route,
    validated: ValidatedFirewallTransport,
    config: &FirewallConfig<'_>,
    runtime: &mut FirewallRuntime<'_>,
    audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    icmpv4_errors: &mut Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    now: MonotonicMillis,
    trace: &mut T,
) -> Result<FirewallPlan, DropReason> {
    let planned = plan_firewall(
        ingress,
        route.egress(),
        ipv4,
        validated,
        None,
        config,
        runtime,
        audit,
        now.0,
    );
    if let Err(reason) = planned {
        if matches!(reason, FirewallRuleDenied | FirewallDefaultDenied) {
            if let Some((runtime, now)) = icmpv4_errors.as_mut() {
                let disposition = decide_icmpv4_error(
                    frame,
                    snapshot,
                    ingress,
                    ipv4,
                    Some(route),
                    Icmpv4ErrorKind::DestinationUnreachableAdministrativelyProhibited,
                    0,
                    runtime,
                    *now,
                    trace,
                );
                trace.record(TraceEvent::Icmpv4DestinationUnreachableDisposition {
                    ingress,
                    disposition,
                });
            }
        }
    }
    planned
}

#[allow(clippy::too_many_arguments)]
fn plan_firewall(
    ingress: IfId,
    egress: IfId,
    ipv4: packet::ValidatedIpv4,
    validated: ValidatedFirewallTransport,
    canonical: Option<FirewallPacket>,
    config: &FirewallConfig<'_>,
    runtime: &mut FirewallRuntime<'_>,
    audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    now_ms: u64,
) -> Result<FirewallPlan, DropReason> {
    let packet = firewall_packet(ingress, egress, ipv4, validated, canonical);
    plan_firewall_packet(packet, config, runtime, audit, now_ms)
}

/// Plans `packet` (of either family) with the firewall, records the decision in
/// the audit buffer, and turns a refusal into its drop reason.
pub(crate) fn plan_firewall_packet(
    packet: FirewallPacket,
    config: &FirewallConfig<'_>,
    runtime: &mut FirewallRuntime<'_>,
    audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    now_ms: u64,
) -> Result<FirewallPlan, DropReason> {
    match runtime.plan_packet(config, packet, now_ms) {
        Ok(plan) => {
            if let Some(audit) = audit.as_deref_mut() {
                audit.record(packet, plan.disposition());
            }
            Ok(plan)
        }
        Err(error) => {
            runtime.record_plan_error(error);
            let disposition = match error {
                FirewallPlanError::RuleDenied(rule_id) => FirewallDisposition {
                    verdict: FirewallVerdict::Drop,
                    class: FirewallConnectionClass::New,
                    source: FirewallPolicySource::Rule(rule_id),
                    matched_action: Some(FirewallAction::Deny),
                    failure: None,
                },
                FirewallPlanError::DefaultDenied => FirewallDisposition {
                    verdict: FirewallVerdict::Drop,
                    class: FirewallConnectionClass::New,
                    source: FirewallPolicySource::Default,
                    matched_action: None,
                    failure: None,
                },
                FirewallPlanError::InvalidInitialTcp(rule_id) => FirewallDisposition {
                    verdict: FirewallVerdict::Drop,
                    class: FirewallConnectionClass::New,
                    source: FirewallPolicySource::Rule(rule_id),
                    matched_action: Some(FirewallAction::AllowStateful),
                    failure: Some(FirewallFailure::InvalidInitialTcp),
                },
                FirewallPlanError::InvalidInitialIcmp(rule_id) => FirewallDisposition {
                    verdict: FirewallVerdict::Drop,
                    class: FirewallConnectionClass::New,
                    source: FirewallPolicySource::Rule(rule_id),
                    matched_action: Some(FirewallAction::AllowStateful),
                    failure: Some(FirewallFailure::InvalidInitialIcmp),
                },
                FirewallPlanError::StateFull(rule_id) => FirewallDisposition {
                    verdict: FirewallVerdict::Drop,
                    class: FirewallConnectionClass::New,
                    source: FirewallPolicySource::Rule(rule_id),
                    matched_action: Some(FirewallAction::AllowStateful),
                    failure: Some(FirewallFailure::StateTableFull),
                },
                FirewallPlanError::ClockRegression => {
                    return Err(match error {
                        FirewallPlanError::ClockRegression => FirewallClockRegression,
                        FirewallPlanError::RuleDenied(_)
                        | FirewallPlanError::DefaultDenied
                        | FirewallPlanError::InvalidInitialTcp(_)
                        | FirewallPlanError::InvalidInitialIcmp(_)
                        | FirewallPlanError::StateFull(_) => {
                            unreachable!("policy errors were handled above")
                        }
                    });
                }
            };
            if let Some(audit) = audit.as_deref_mut() {
                audit.record(packet, disposition);
            }
            Err(match error {
                FirewallPlanError::RuleDenied(_) => FirewallRuleDenied,
                FirewallPlanError::DefaultDenied => FirewallDefaultDenied,
                FirewallPlanError::InvalidInitialTcp(_) => FirewallTcpInvalidInitialFlags,
                FirewallPlanError::InvalidInitialIcmp(_) => FirewallIcmpReplyWithoutRequest,
                FirewallPlanError::StateFull(_) => FirewallStateTableFull,
                FirewallPlanError::ClockRegression => FirewallClockRegression,
            })
        }
    }
}

/// Read-only check whether a route-missing packet would be silently dropped by
/// an egress-dependent NAT gate for *some* egress if it had a route.
///
/// A route hit runs these gates before the firewall plan: the
/// external-to-internal bypass reject (any NAT config whose outside is the
/// ingress), the combined realm-mismatch crossing reject, and the inside to
/// outside NAT runtime/authority requirement. Answering such a route miss
/// with ICMP while the route hit stays silent would let the sender learn which
/// destinations are routed toward the guarded realm, so the route miss stays
/// silent instead. Nothing (counters, traces, state) is mutated.
#[allow(clippy::too_many_arguments)]
fn route_miss_may_hit_nat_reject(
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    source: crate::Ipv4Address,
    protocol: u8,
    combined_realm_mismatch: bool,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_udp: &Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    nat44_tcp: &Option<&mut Nat44TcpRuntime<'_>>,
    nat44_icmp_config: Option<&Nat44IcmpConfig>,
    nat44_icmp: &Option<&mut Nat44IcmpRuntime<'_>>,
) -> bool {
    let udp_outside = nat44_udp_config.is_some_and(|config| ingress == config.outside());
    let tcp_outside = nat44_tcp_config.is_some_and(|config| ingress == config.outside());
    if udp_outside || tcp_outside {
        return true;
    }
    let udp_inside = nat44_udp_config
        .is_some_and(|config| nat_inside(snapshot, ingress, source, config.inside()));
    let tcp_inside = nat44_tcp_config
        .is_some_and(|config| nat_inside(snapshot, ingress, source, config.inside()));
    let icmp_nat = nat44_icmp_config.is_some() && protocol == 1;
    if combined_realm_mismatch
        && (matches!(protocol, 6 | 17) || icmp_nat)
        && (udp_inside || tcp_inside)
    {
        return true;
    }
    if let Some(config) = nat44_icmp_config
        .filter(|config| icmp_nat && nat_inside(snapshot, ingress, source, config.inside()))
    {
        let usable = config.authority_matches(snapshot)
            && nat44_icmp
                .as_deref()
                .is_some_and(|runtime| runtime.config() == *config);
        if !usable {
            return true;
        }
    }
    if let Some(config) = nat44_udp_config.filter(|_| udp_inside && protocol == 17) {
        let usable = config.authority_matches(snapshot)
            && nat44_udp
                .as_deref()
                .is_some_and(|runtime| runtime.config() == *config);
        if !usable {
            return true;
        }
    }
    if let Some(config) = nat44_tcp_config.filter(|_| tcp_inside && protocol == 6) {
        let usable = config.authority_matches(snapshot)
            && nat44_tcp
                .as_deref()
                .is_some_and(|runtime| runtime.config() == *config);
        if !usable {
            return true;
        }
    }
    false
}

pub(crate) fn require_firewall_runtime<'runtime, 'state>(
    snapshot: &ForwardingSnapshot<'_>,
    config: &FirewallConfig<'_>,
    runtime: &'runtime mut Option<&mut FirewallRuntime<'state>>,
) -> Result<&'runtime mut FirewallRuntime<'state>, DropReason> {
    if !config.authority_matches(snapshot) {
        if let Some(runtime) = runtime.as_deref_mut() {
            runtime.record_config_mismatch();
        }
        return Err(FirewallConfigMismatch);
    }
    let Some(runtime) = runtime.as_deref_mut() else {
        return Err(FirewallRuntimeUnavailable);
    };
    if !runtime.config_matches(config) {
        runtime.record_config_mismatch();
        return Err(FirewallConfigMismatch);
    }
    Ok(runtime)
}

#[derive(Clone, Copy)]
struct ValidatedFirewallTransport {
    protocol: FirewallProtocol,
    source_port: u16,
    destination_port: u16,
    tcp_flags: u8,
}

/// Lets an IPv4 packet for the router through the forward firewall, as a packet
/// forwarded out of the VRF's kernel interface `kernel` (rules name it `rt-default`):
/// a flow it opens lets the kernel's replies back out.
fn admit_ipv4_to_kernel(
    frame: &[u8],
    ingress: IfId,
    kernel: IfId,
    outer: &ForwardingSnapshot<'_>,
    config: &FirewallConfig<'_>,
    firewall: &mut Option<&mut FirewallRuntime<'_>>,
    audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
) -> Result<(), DropReason> {
    let mut ipv4 = packet::validate_ipv4_frame(frame)?;
    let runtime = require_firewall_runtime(outer, config, firewall)?;
    let flags_fragment =
        packet::read_u16(frame, ipv4.header_offset + 6).ok_or(FirewallFragmentUnsupported)?;
    if flags_fragment & 0x1fff != 0 {
        // A later fragment: the kernel puts it together with its first fragment,
        // which the rules judge, and drops it if that one did not come.
        return Ok(());
    }
    // A first fragment has the whole transport header.
    ipv4.first_fragment = flags_fragment & 0x2000 != 0;
    if ipv4.protocol == 1 && ipv4.header_len == 20 && icmp_error_type(frame, ipv4).is_some() {
        return admit_icmpv4_error_to_kernel(frame, ipv4, ingress, kernel, runtime, outer.now.0);
    }
    let validated = validate_firewall_transport(frame, ipv4)?;
    let packet = firewall_packet(ingress, kernel, ipv4, validated, None);
    let plan = plan_firewall_packet(packet, config, runtime, audit, outer.now.0)?;
    runtime.commit(plan).map_err(|_| FirewallStateTableFull)
}

/// The type of an ICMPv4 error (Destination Unreachable, Time Exceeded, Parameter
/// Problem) in `frame`, if it is one.
fn icmp_error_type(frame: &[u8], ipv4: packet::ValidatedIpv4) -> Option<u8> {
    let kind = *frame.get(ipv4.header_offset + ipv4.header_len)?;
    matches!(kind, 3 | 11 | 12).then_some(kind)
}

/// An ICMPv4 error for the router passes when it is about a flow the firewall lets
/// through and is addressed to the quoted packet's sender (RFC 792; as for IPv6 and
/// Linux's conntrack): the router learns the path MTU of its own connections.
fn admit_icmpv4_error_to_kernel(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
    ingress: IfId,
    kernel: IfId,
    runtime: &FirewallRuntime<'_>,
    now_ms: u64,
) -> Result<(), DropReason> {
    // The quoted packet went the other way: from the kernel out of `ingress`.
    let packet = quoted_icmpv4_flow(frame, ipv4, kernel, ingress)?;
    runtime
        .inspect_related_packet(packet, true, now_ms)
        .map(|_| ())
        .map_err(|error| match error {
            FirewallRelatedIcmpv4Error::ClockRegression => FirewallClockRegression,
            _ => FirewallRelatedIcmpv4Unsupported,
        })
}

/// The packet an ICMPv4 error quotes, as the firewall sees it: it went from
/// `quoted_ingress` out of `quoted_egress`, and it came from the error's
/// destination (the quoted source must be it, so that a host cannot make an error
/// about another host's flow).
fn quoted_icmpv4_flow(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
    quoted_ingress: IfId,
    quoted_egress: IfId,
) -> Result<FirewallPacket, DropReason> {
    let unrelated = FirewallRelatedIcmpv4Unsupported;
    let end = ipv4.header_offset + ipv4.total_len;
    let quoted = ipv4.header_offset + ipv4.header_len + 8;
    let inner = frame.get(quoted..end.min(frame.len())).ok_or(unrelated)?;
    if inner.len() < 20 || inner[0] >> 4 != 4 {
        return Err(unrelated);
    }
    let inner_header = usize::from(inner[0] & 0x0f) * 4;
    // A whole datagram or a first fragment: a later one has no ports to match.
    let quoted_offset = u16::from_be_bytes([inner[6], inner[7]]) & 0x1fff;
    if inner_header < 20 || quoted_offset != 0 {
        return Err(unrelated);
    }
    let source = crate::Ipv4Address::from_octets([inner[12], inner[13], inner[14], inner[15]]);
    let destination = crate::Ipv4Address::from_octets([inner[16], inner[17], inner[18], inner[19]]);
    if source != ipv4.destination {
        return Err(unrelated);
    }
    let transport = inner.get(inner_header..inner_header + 8).ok_or(unrelated)?;
    let port = |i: usize| u16::from_be_bytes([transport[i], transport[i + 1]]);
    let (protocol, source_port, destination_port, tcp_flags) = match inner[9] {
        6 => (FirewallProtocol::Tcp, port(0), port(2), 0),
        17 => (FirewallProtocol::Udp, port(0), port(2), 0),
        1 => match crate::forwarding::nat44_icmp_query::firewall_ports(transport[0], port(4)) {
            Some((source_port, destination_port)) => (
                FirewallProtocol::Icmp,
                source_port,
                destination_port,
                if transport[0] == 0 || transport[0] == 14 {
                    crate::firewall::FIREWALL_ICMP_REPLY
                } else {
                    0
                },
            ),
            None => return Err(unrelated),
        },
        _ => return Err(unrelated),
    };
    Ok(FirewallPacket {
        ingress: quoted_ingress,
        egress: quoted_egress,
        source: source.into(),
        destination: destination.into(),
        protocol,
        source_port,
        destination_port,
        tcp_flags,
    })
}

/// Whether `ipv4` is a whole ICMPv4 error the firewall passes as RELATED to the
/// flow it quotes (Destination Unreachable, Time Exceeded, Parameter Problem),
/// instead of judging it by the rules as a packet of its own.
fn is_related_icmpv4_error_candidate(frame: &[u8], ipv4: packet::ValidatedIpv4) -> bool {
    ipv4.protocol == 1
        && ipv4.header_len == 20
        && packet::read_u16(frame, ipv4.header_offset + 6).is_some_and(|flags| flags & 0x3fff == 0)
        && peek_icmp_type(frame, ipv4).is_some_and(|kind| matches!(kind, 3 | 11 | 12))
}

/// Whether a packet from `ingress` is on NAT's inside: from the inside interface, or
/// from the router itself (the kernel's interface), whose own packets NAT translates
/// as a host's (`docs/design/fe-ce-split.md`, "kernelは内側のホスト").
///
/// The router's own packets are inside only when they leave from its address on the
/// inside (the kernel's source with NAT): those from another of its addresses, such
/// as the outside one its services listen on, pass NAT by as before.
fn nat_inside(
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    source: crate::Ipv4Address,
    inside: IfId,
) -> bool {
    ingress == inside
        || (snapshot.is_kernel_ingress(ingress)
            && snapshot
                .route_lookup(source)
                .is_some_and(|route| route.egress() == inside))
}

fn validate_firewall_transport(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
) -> Result<ValidatedFirewallTransport, DropReason> {
    if ipv4.header_len != 20 {
        return Err(FirewallIpv4OptionsUnsupported);
    }
    let flags_fragment =
        packet::read_u16(frame, ipv4.header_offset + 6).ok_or(FirewallFragmentUnsupported)?;
    // A whole datagram, or a first fragment the fragment association table
    // admitted (NAT-FRAG: its decision covers the later fragments). Any
    // other fragment never reaches a decision with the table bound, and is
    // refused without it (the `refuse` mode).
    if !matches!(flags_fragment & 0x7fff, 0 | 0x4000) && !first_fragment(ipv4, flags_fragment) {
        return Err(FirewallFragmentUnsupported);
    }
    let protocol = FirewallProtocol::from_ipv4(ipv4.protocol).ok_or(FirewallUnsupportedProtocol)?;
    let packet = match protocol {
        FirewallProtocol::Icmp => {
            let (source_port, destination_port, tcp_flags) =
                validate_firewall_icmp_query(frame, ipv4)?;
            ValidatedFirewallTransport {
                protocol,
                source_port,
                destination_port,
                tcp_flags,
            }
        }
        // `from_ipv4` never gives ICMPv6.
        FirewallProtocol::Icmpv6 => return Err(FirewallUnsupportedProtocol),
        FirewallProtocol::Tcp => {
            let tcp = validate_nat44_tcp(frame, ipv4).map_err(|reason| match reason {
                Nat44TcpHeaderTruncated => FirewallTcpHeaderTruncated,
                Nat44TcpDataOffsetTooSmall => FirewallTcpDataOffsetTooSmall,
                Nat44TcpDataOffsetExceedsIpv4Payload => FirewallTcpDataOffsetExceedsIpv4Payload,
                Nat44TcpChecksumInvalid => FirewallTcpChecksumInvalid,
                _ => FirewallTcpHeaderTruncated,
            })?;
            if tcp.source_port == 0 || tcp.destination_port == 0 {
                return Err(FirewallTcpPortZero);
            }
            ValidatedFirewallTransport {
                protocol,
                source_port: tcp.source_port,
                destination_port: tcp.destination_port,
                tcp_flags: tcp.flags,
            }
        }
        FirewallProtocol::Udp => {
            let udp = validate_nat44_udp(frame, ipv4).map_err(|reason| match reason {
                Nat44UdpHeaderTruncated => FirewallUdpHeaderTruncated,
                Nat44UdpLengthTooSmall => FirewallUdpLengthTooSmall,
                Nat44UdpLengthExceedsIpv4Payload => FirewallUdpLengthExceedsIpv4Payload,
                _ => FirewallUdpHeaderTruncated,
            })?;
            if udp.destination_port == 0 {
                return Err(FirewallUdpDestinationPortZero);
            }
            // The checksum of a first fragment covers data still to come:
            // the receiver checks it after reassembly.
            if udp.checksum != 0
                && !ipv4.first_fragment
                && !udp_checksum_valid(frame, ipv4, udp.offset)
            {
                return Err(FirewallUdpChecksumInvalid);
            }
            ValidatedFirewallTransport {
                protocol,
                source_port: udp.source_port,
                destination_port: udp.destination_port,
                tcp_flags: 0,
            }
        }
    };
    Ok(packet)
}

fn firewall_packet(
    ingress: IfId,
    egress: IfId,
    ipv4: packet::ValidatedIpv4,
    validated: ValidatedFirewallTransport,
    canonical: Option<FirewallPacket>,
) -> FirewallPacket {
    canonical.unwrap_or(FirewallPacket {
        ingress,
        egress,
        source: ipv4.source.into(),
        destination: ipv4.destination.into(),
        protocol: validated.protocol,
        source_port: validated.source_port,
        destination_port: validated.destination_port,
        tcp_flags: validated.tcp_flags,
    })
}

fn udp_checksum_valid(frame: &[u8], ipv4: packet::ValidatedIpv4, udp_offset: usize) -> bool {
    let Some(length) = packet::read_u16(frame, udp_offset + 4) else {
        return false;
    };
    let length_usize = usize::from(length);
    let Some(end) = udp_offset.checked_add(length_usize) else {
        return false;
    };
    let Some(segment) = frame.get(udp_offset..end) else {
        return false;
    };
    transport_checksum_valid(ipv4.source, ipv4.destination, 17, length, segment)
}

fn transport_checksum_valid(
    source: crate::Ipv4Address,
    destination: crate::Ipv4Address,
    protocol: u8,
    length: u16,
    segment: &[u8],
) -> bool {
    let source = source.octets();
    let destination = destination.octets();
    let sum = u32::from(u16::from_be_bytes([source[0], source[1]]))
        + u32::from(u16::from_be_bytes([source[2], source[3]]))
        + u32::from(u16::from_be_bytes([destination[0], destination[1]]))
        + u32::from(u16::from_be_bytes([destination[2], destination[3]]))
        + u32::from(protocol)
        + u32::from(length);
    crate::checksum::ones_complement_sum(sum, segment) == 0xffff
}

fn nat44_icmpv4_drop<T: TraceSink>(
    ingress: IfId,
    reason: DropReason,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    Err(trace_nat44_icmpv4_drop(ingress, reason, trace))
}

#[allow(clippy::too_many_arguments)]
fn decide_nat44_udp_outbound<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    forwarding: Ipv4RewriteDecision,
    config: &Nat44UdpConfig,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    read_only_plan: bool,
    now: MonotonicMillis,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    let runtime = require_nat44_udp_runtime(snapshot, config, nat44_udp, ingress, trace)?;
    if !read_only_plan {
        if let Err(error) = runtime.observe_now(now.0) {
            let (reason, disposition) = nat44_udp_plan_error(error);
            trace.record(TraceEvent::Nat44Udp {
                ingress,
                disposition,
            });
            return Err(reason);
        }
    }
    if ipv4.header_len > 20 {
        return nat44_udp_drop(ingress, Ipv4OptionsUnsupported, trace);
    }
    if ipv4.protocol != 17 {
        return nat44_udp_drop(ingress, Nat44UdpUnsupportedTransport, trace);
    }
    if let Err(reason) = validate_nat44_unfragmented(frame, ipv4) {
        return nat44_udp_drop(ingress, reason, trace);
    }
    let udp = match validate_nat44_udp(frame, ipv4) {
        Ok(udp) => udp,
        Err(reason) => return nat44_udp_drop(ingress, reason, trace),
    };
    if udp.source_port == 0 {
        return nat44_udp_drop(ingress, Nat44UdpSourcePortZero, trace);
    }
    // The router's own address is a source only for its own packets (from the
    // kernel's interface); from anywhere else it is spoofed.
    if !icmp_error_source_is_host(snapshot, ipv4.source)
        || (snapshot.is_local_ipv4(ipv4.source) && !snapshot.is_kernel_ingress(ingress))
        || ipv4.source == config.public_address()
    {
        return nat44_udp_drop(ingress, Nat44UdpSourceForbidden, trace);
    }
    if snapshot
        .route_lookup(ipv4.source)
        .is_none_or(|reverse| reverse.egress() != config.inside())
    {
        return nat44_udp_drop(ingress, Nat44UdpReverseAuthorityMismatch, trace);
    }
    let planned = if read_only_plan {
        runtime.plan_outbound_read_only(
            ipv4.source,
            udp.source_port,
            ipv4.destination,
            udp.destination_port,
            now.0,
        )
    } else {
        runtime.plan_outbound(
            ipv4.source,
            udp.source_port,
            ipv4.destination,
            udp.destination_port,
            now.0,
        )
    };
    let plan = match planned {
        Ok(plan) => plan,
        Err(error) => {
            if read_only_plan {
                runtime.record_read_only_plan_error(error);
            } else {
                runtime.record_plan_error(error);
            }
            let (reason, disposition) = nat44_udp_plan_error(error);
            trace.record(TraceEvent::Nat44Udp {
                ingress,
                disposition,
            });
            return Err(reason);
        }
    };
    build_nat44_udp_rewrite(
        ipv4,
        udp,
        forwarding,
        ipv4.source,
        config.public_address(),
        udp.source_port,
        plan.public_port(),
        Nat44UdpTransition::Outbound(plan),
        plan.disposition(),
    )
}

#[allow(clippy::too_many_arguments)]
fn decide_nat44_udp_inbound<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    config: &Nat44UdpConfig,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    firewall_config: Option<&FirewallConfig<'_>>,
    firewall: &mut Option<&mut FirewallRuntime<'_>>,
    firewall_audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    firewall_validated: Option<ValidatedFirewallTransport>,
    firewall_plan: &mut Option<FirewallPlan>,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    let now = snapshot.now;
    let runtime = require_nat44_udp_runtime(snapshot, config, nat44_udp, ingress, trace)?;
    if firewall_config.is_none() {
        if let Err(error) = runtime.observe_now(now.0) {
            let (reason, disposition) = nat44_udp_plan_error(error);
            trace.record(TraceEvent::Nat44Udp {
                ingress,
                disposition,
            });
            return Err(reason);
        }
    }
    if ipv4.header_len > 20 {
        return nat44_udp_drop(ingress, Ipv4OptionsUnsupported, trace);
    }
    if let Err(reason) = validate_nat44_unfragmented(frame, ipv4) {
        return nat44_udp_drop(ingress, reason, trace);
    }
    let udp = match validate_nat44_udp(frame, ipv4) {
        Ok(udp) => udp,
        Err(reason) => return nat44_udp_drop(ingress, reason, trace),
    };
    if !icmp_error_source_is_host(snapshot, ipv4.source) || snapshot.is_local_ipv4(ipv4.source) {
        return nat44_udp_drop(ingress, Nat44UdpSourceForbidden, trace);
    }
    let planned = if firewall_config.is_some() {
        runtime.plan_inbound_read_only(udp.destination_port, ipv4.source, udp.source_port, now.0)
    } else {
        runtime.plan_inbound(udp.destination_port, ipv4.source, udp.source_port, now.0)
    };
    let plan = match planned {
        Ok(plan) => plan,
        Err(error) => {
            if firewall_config.is_some() {
                runtime.record_read_only_plan_error(error);
            } else {
                runtime.record_plan_error(error);
            }
            let (reason, disposition) = nat44_udp_plan_error(error);
            trace.record(TraceEvent::Nat44Udp {
                ingress,
                disposition,
            });
            return Err(reason);
        }
    };
    let internal_address = plan.internal_address();
    let Some(reverse_route) = snapshot.route_lookup(internal_address) else {
        return nat44_udp_drop(ingress, Nat44UdpReverseAuthorityMismatch, trace);
    };
    if reverse_route.egress() != config.inside() {
        return nat44_udp_drop(ingress, Nat44UdpWrongEgress, trace);
    }
    // NAT turned it back to the router's own address: it goes to the router's host,
    // out of the kernel's interface, as to a host behind the inside interface.
    let kernel = snapshot
        .is_local_ipv4(internal_address)
        .then(|| snapshot.kernel_interface_of(snapshot))
        .flatten();
    let egress = kernel.unwrap_or(reverse_route.egress());
    if let Some(firewall_config) = firewall_config {
        let firewall_packet = FirewallPacket {
            ingress,
            egress,
            source: ipv4.source.into(),
            destination: internal_address.into(),
            protocol: FirewallProtocol::Udp,
            source_port: udp.source_port,
            destination_port: plan.internal_port(),
            tcp_flags: 0,
        };
        let firewall_runtime = require_firewall_runtime(snapshot, firewall_config, firewall)?;
        *firewall_plan = Some(plan_firewall(
            ingress,
            egress,
            ipv4,
            firewall_validated.expect("inbound firewall packet was preflight validated"),
            Some(firewall_packet),
            firewall_config,
            firewall_runtime,
            firewall_audit,
            now.0,
        )?);
    }
    // A packet for the router is not forwarded: its TTL is neither checked nor
    // decreased (RFC 1812 section 5.3.1).
    if kernel.is_none() && ipv4.ttl <= 1 {
        return nat44_udp_drop(ingress, Ipv4TtlExpired, trace);
    }
    let new_ttl = if kernel.is_some() {
        ipv4.ttl
    } else {
        ipv4.ttl - 1
    };
    let target = reverse_route.next_hop().unwrap_or(internal_address);
    let interface = snapshot.interface(egress).ok_or(InterfaceMiss)?;
    let destination_mac = if kernel.is_some() {
        interface.mac
    } else if let Some(neighbor) = snapshot.static_neighbor(egress, target) {
        neighbor.mac
    } else {
        return nat44_udp_drop(ingress, NeighborUnresolved, trace);
    };
    let ttl_offset = ipv4.header_offset + 8;
    let checksum_offset = ipv4.header_offset + 10;
    let forwarding = Ipv4RewriteDecision {
        egress,
        source_mac: interface.mac.0,
        destination_mac: destination_mac.0,
        ttl_offset,
        checksum_offset,
        checksum_end: checksum_offset + 2,
        old_ttl_protocol: u16::from_be_bytes([ipv4.ttl, ipv4.protocol]),
        new_ttl_protocol: u16::from_be_bytes([new_ttl, ipv4.protocol]),
        old_checksum: ipv4.checksum,
    };
    trace.record(TraceEvent::Routed {
        egress,
        neighbor_target: target,
    });
    build_nat44_udp_rewrite(
        ipv4,
        udp,
        forwarding,
        ipv4.destination,
        internal_address,
        udp.destination_port,
        plan.internal_port(),
        Nat44UdpTransition::Inbound(plan),
        plan.disposition(),
    )
}

#[allow(clippy::too_many_arguments)]
fn decide_nat44_tcp_outbound<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    forwarding: Ipv4RewriteDecision,
    config: &Nat44TcpConfig,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    read_only_plan: bool,
    now: MonotonicMillis,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    let runtime = require_nat44_tcp_runtime(snapshot, config, nat44_tcp, ingress, trace)?;
    if !read_only_plan {
        if let Err(error) = runtime.observe_now(now.0) {
            let (reason, disposition) = nat44_tcp_plan_error(error);
            trace.record(TraceEvent::Nat44Tcp {
                ingress,
                disposition,
            });
            return Err(reason);
        }
    }
    if ipv4.header_len > 20 {
        return nat44_tcp_drop(ingress, Ipv4OptionsUnsupported, trace);
    }
    if ipv4.protocol != 6 {
        return nat44_tcp_drop(ingress, Nat44TcpUnsupportedTransport, trace);
    }
    if let Err(reason) = validate_nat44_tcp_unfragmented(frame, ipv4) {
        return nat44_tcp_drop(ingress, reason, trace);
    }
    let tcp = match validate_nat44_tcp(frame, ipv4) {
        Ok(tcp) => tcp,
        Err(reason) => return nat44_tcp_drop(ingress, reason, trace),
    };
    if tcp.source_port == 0 {
        return nat44_tcp_drop(ingress, Nat44TcpSourcePortZero, trace);
    }
    // The router's own address is a source only for its own packets (from the
    // kernel's interface); from anywhere else it is spoofed.
    if !icmp_error_source_is_host(snapshot, ipv4.source)
        || (snapshot.is_local_ipv4(ipv4.source) && !snapshot.is_kernel_ingress(ingress))
        || ipv4.source == config.public_address()
    {
        return nat44_tcp_drop(ingress, Nat44TcpSourceForbidden, trace);
    }
    if snapshot
        .route_lookup(ipv4.source)
        .is_none_or(|reverse| reverse.egress() != config.inside())
    {
        return nat44_tcp_drop(ingress, Nat44TcpReverseAuthorityMismatch, trace);
    }
    let segment = crate::nat44_tcp_state::Nat44TcpSegment::from_flags(tcp.flags);
    let planned = if read_only_plan {
        runtime.plan_outbound_read_only(
            ipv4.source,
            tcp.source_port,
            ipv4.destination,
            tcp.destination_port,
            segment,
            now.0,
        )
    } else {
        runtime.plan_outbound(
            ipv4.source,
            tcp.source_port,
            ipv4.destination,
            tcp.destination_port,
            segment,
            now.0,
        )
    };
    let plan = match planned {
        Ok(plan) => plan,
        Err(error) => {
            if read_only_plan {
                runtime.record_read_only_plan_error(error);
            } else {
                runtime.record_plan_error(error);
            }
            let (reason, disposition) = nat44_tcp_plan_error(error);
            trace.record(TraceEvent::Nat44Tcp {
                ingress,
                disposition,
            });
            return Err(reason);
        }
    };
    build_nat44_tcp_rewrite(
        ipv4,
        tcp,
        forwarding,
        ipv4.source,
        config.public_address(),
        tcp.source_port,
        plan.public_port(),
        Nat44TcpTransition::Outbound(plan),
        plan.disposition(),
    )
}

#[allow(clippy::too_many_arguments)]
fn decide_nat44_tcp_inbound<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    config: &Nat44TcpConfig,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    firewall_config: Option<&FirewallConfig<'_>>,
    firewall: &mut Option<&mut FirewallRuntime<'_>>,
    firewall_audit: &mut Option<&mut FirewallAuditBuffer<'_>>,
    firewall_validated: Option<ValidatedFirewallTransport>,
    firewall_plan: &mut Option<FirewallPlan>,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    let now = snapshot.now;
    let runtime = require_nat44_tcp_runtime(snapshot, config, nat44_tcp, ingress, trace)?;
    if firewall_config.is_none() {
        if let Err(error) = runtime.observe_now(now.0) {
            let (reason, disposition) = nat44_tcp_plan_error(error);
            trace.record(TraceEvent::Nat44Tcp {
                ingress,
                disposition,
            });
            return Err(reason);
        }
    }
    if ipv4.header_len > 20 {
        return nat44_tcp_drop(ingress, Ipv4OptionsUnsupported, trace);
    }
    if let Err(reason) = validate_nat44_tcp_unfragmented(frame, ipv4) {
        return nat44_tcp_drop(ingress, reason, trace);
    }
    let tcp = match validate_nat44_tcp(frame, ipv4) {
        Ok(tcp) => tcp,
        Err(reason) => return nat44_tcp_drop(ingress, reason, trace),
    };
    if tcp.source_port == 0 {
        return nat44_tcp_drop(ingress, Nat44TcpSourcePortZero, trace);
    }
    if !icmp_error_source_is_host(snapshot, ipv4.source) || snapshot.is_local_ipv4(ipv4.source) {
        return nat44_tcp_drop(ingress, Nat44TcpSourceForbidden, trace);
    }
    // Same initial-SYN predicate as outbound: SYN=1 with ACK/RST/FIN=0.
    // Only such a packet may initiate a session through the NAT filter; a
    // bound firewall still plans the translated packet below.
    let segment = crate::nat44_tcp_state::Nat44TcpSegment::from_flags(tcp.flags);
    let planned = if firewall_config.is_some() {
        runtime.plan_inbound_read_only(
            tcp.destination_port,
            ipv4.source,
            tcp.source_port,
            segment,
            now.0,
        )
    } else {
        runtime.plan_inbound(
            tcp.destination_port,
            ipv4.source,
            tcp.source_port,
            segment,
            now.0,
        )
    };
    let plan = match planned {
        Ok(plan) => plan,
        Err(error) => {
            if firewall_config.is_some() {
                runtime.record_read_only_plan_error(error);
            } else {
                runtime.record_plan_error(error);
            }
            let (reason, disposition) = nat44_tcp_plan_error(error);
            trace.record(TraceEvent::Nat44Tcp {
                ingress,
                disposition,
            });
            // RFC 5382 REQ-4: the unsolicited SYN is dropped silently now;
            // a copy may be held for a delayed ICMP Port Unreachable, timed by
            // the batch's clock.
            if segment.is_initial_syn()
                && matches!(
                    error,
                    Nat44TcpPlanError::MappingMiss | Nat44TcpPlanError::SessionMiss
                )
            {
                hold_unsolicited_syn(
                    frame,
                    snapshot,
                    ipv4,
                    tcp.destination_port,
                    tcp.source_port,
                    config,
                    runtime,
                    firewall_config,
                    firewall.as_deref_mut(),
                    now,
                    trace,
                );
            }
            return Err(reason);
        }
    };
    let internal_address = plan.internal_address();
    let Some(reverse_route) = snapshot.route_lookup(internal_address) else {
        return nat44_tcp_drop(ingress, Nat44TcpReverseAuthorityMismatch, trace);
    };
    if reverse_route.egress() != config.inside() {
        return nat44_tcp_drop(ingress, Nat44TcpWrongEgress, trace);
    }
    // NAT turned it back to the router's own address: it goes to the router's host,
    // out of the kernel's interface, as to a host behind the inside interface.
    let kernel = snapshot
        .is_local_ipv4(internal_address)
        .then(|| snapshot.kernel_interface_of(snapshot))
        .flatten();
    let egress = kernel.unwrap_or(reverse_route.egress());
    if let Some(firewall_config) = firewall_config {
        let firewall_packet = FirewallPacket {
            ingress,
            egress,
            source: ipv4.source.into(),
            destination: internal_address.into(),
            protocol: FirewallProtocol::Tcp,
            source_port: tcp.source_port,
            destination_port: plan.internal_port(),
            tcp_flags: tcp.flags,
        };
        let firewall_runtime = require_firewall_runtime(snapshot, firewall_config, firewall)?;
        *firewall_plan = Some(plan_firewall(
            ingress,
            egress,
            ipv4,
            firewall_validated.expect("inbound firewall packet was preflight validated"),
            Some(firewall_packet),
            firewall_config,
            firewall_runtime,
            firewall_audit,
            now.0,
        )?);
    }
    // A packet for the router is not forwarded: its TTL is neither checked nor
    // decreased (RFC 1812 section 5.3.1).
    if kernel.is_none() && ipv4.ttl <= 1 {
        return nat44_tcp_drop(ingress, Ipv4TtlExpired, trace);
    }
    let new_ttl = if kernel.is_some() {
        ipv4.ttl
    } else {
        ipv4.ttl - 1
    };
    let target = reverse_route.next_hop().unwrap_or(internal_address);
    let interface = snapshot.interface(egress).ok_or(InterfaceMiss)?;
    let destination_mac = if kernel.is_some() {
        interface.mac
    } else if let Some(neighbor) = snapshot.static_neighbor(egress, target) {
        neighbor.mac
    } else {
        return nat44_tcp_drop(ingress, NeighborUnresolved, trace);
    };
    let ttl_offset = ipv4.header_offset + 8;
    let checksum_offset = ipv4.header_offset + 10;
    let forwarding = Ipv4RewriteDecision {
        egress,
        source_mac: interface.mac.0,
        destination_mac: destination_mac.0,
        ttl_offset,
        checksum_offset,
        checksum_end: checksum_offset + 2,
        old_ttl_protocol: u16::from_be_bytes([ipv4.ttl, ipv4.protocol]),
        new_ttl_protocol: u16::from_be_bytes([new_ttl, ipv4.protocol]),
        old_checksum: ipv4.checksum,
    };
    trace.record(TraceEvent::Routed {
        egress,
        neighbor_target: target,
    });
    build_nat44_tcp_rewrite(
        ipv4,
        tcp,
        forwarding,
        ipv4.destination,
        internal_address,
        tcp.destination_port,
        plan.internal_port(),
        Nat44TcpTransition::Inbound(plan),
        plan.disposition(),
    )
}

#[derive(Clone, Copy)]
struct ValidatedNat44Tcp {
    offset: usize,
    source_port: u16,
    destination_port: u16,
    checksum: u16,
    flags: u8,
}

/// NAT44 translates whole datagrams (MTU2, NAT44-008: MF clear and offset
/// 0; DF and the reserved flag are ignored and preserved; a DF-clear
/// datagram gets a new ID after translation,
/// [`rewrite_translated_non_atomic_id`]) and first fragments the fragment
/// association table admitted (NAT-FRAG, RFC 4787 REQ-14), whose later
/// fragments follow their translation. Any other fragment is refused as
/// [`DropReason::Nat44TcpNonAtomicIpv4Unsupported`].
fn validate_nat44_tcp_unfragmented(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
) -> Result<(), DropReason> {
    let flags_fragment =
        packet::read_u16(frame, ipv4.header_offset + 6).ok_or(Ipv4HeaderLengthExceedsPacket)?;
    if flags_fragment & 0x3fff != 0 && !first_fragment(ipv4, flags_fragment) {
        return Err(Nat44TcpNonAtomicIpv4Unsupported);
    }
    Ok(())
}

/// Whether `ipv4` is a first fragment (MF set, offset 0, reserved flag
/// clear; DF may be set) that the fragment association table admitted
/// (NAT-FRAG). The NAT and the firewall decide on it like a whole datagram,
/// checking its transport header but not the transport checksum or the UDP
/// length, which cover the whole datagram.
fn first_fragment(ipv4: packet::ValidatedIpv4, flags_fragment: u16) -> bool {
    ipv4.first_fragment && flags_fragment & 0xbfff == 0x2000
}

fn validate_nat44_tcp(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
) -> Result<ValidatedNat44Tcp, DropReason> {
    let offset = ipv4
        .header_offset
        .checked_add(ipv4.header_len)
        .ok_or(Nat44TcpHeaderTruncated)?;
    let ipv4_end = ipv4
        .header_offset
        .checked_add(ipv4.total_len)
        .ok_or(Nat44TcpHeaderTruncated)?;
    let minimum_end = offset.checked_add(20).ok_or(Nat44TcpHeaderTruncated)?;
    if minimum_end > ipv4_end || frame.get(offset..minimum_end).is_none() {
        return Err(Nat44TcpHeaderTruncated);
    }
    let data_offset_words = frame[offset + 12] >> 4;
    if data_offset_words < 5 {
        return Err(Nat44TcpDataOffsetTooSmall);
    }
    let header_len = usize::from(data_offset_words) * 4;
    if offset
        .checked_add(header_len)
        .is_none_or(|header_end| header_end > ipv4_end)
    {
        return Err(Nat44TcpDataOffsetExceedsIpv4Payload);
    }
    let segment = frame.get(offset..ipv4_end).ok_or(Nat44TcpHeaderTruncated)?;
    // A first fragment holds the whole header (checked above, RFC 1858's
    // tiny fragment) but not the whole segment its checksum covers.
    if !ipv4.first_fragment && !tcp_checksum_valid(ipv4.source, ipv4.destination, segment) {
        return Err(Nat44TcpChecksumInvalid);
    }
    Ok(ValidatedNat44Tcp {
        offset,
        source_port: packet::read_u16(frame, offset).ok_or(Nat44TcpHeaderTruncated)?,
        destination_port: packet::read_u16(frame, offset + 2).ok_or(Nat44TcpHeaderTruncated)?,
        checksum: packet::read_u16(frame, offset + 16).ok_or(Nat44TcpHeaderTruncated)?,
        flags: frame[offset + 13],
    })
}

fn tcp_checksum_valid(
    source: crate::Ipv4Address,
    destination: crate::Ipv4Address,
    segment: &[u8],
) -> bool {
    let source = source.octets();
    let destination = destination.octets();
    let Ok(length) = u16::try_from(segment.len()) else {
        return false;
    };
    let sum = u32::from(u16::from_be_bytes([source[0], source[1]]))
        + u32::from(u16::from_be_bytes([source[2], source[3]]))
        + u32::from(u16::from_be_bytes([destination[0], destination[1]]))
        + u32::from(u16::from_be_bytes([destination[2], destination[3]]))
        + 6
        + u32::from(length);
    crate::checksum::ones_complement_sum(sum, segment) == 0xffff
}

#[allow(clippy::too_many_arguments)]
fn build_nat44_tcp_rewrite(
    ipv4: packet::ValidatedIpv4,
    tcp: ValidatedNat44Tcp,
    forwarding: Ipv4RewriteDecision,
    old_address: crate::Ipv4Address,
    new_address: crate::Ipv4Address,
    old_port: u16,
    new_port: u16,
    transition: Nat44TcpTransition,
    disposition: Nat44TcpDisposition,
) -> Result<PacketDecision, DropReason> {
    let outbound = matches!(transition, Nat44TcpTransition::Outbound(_));
    let address_offset = ipv4
        .header_offset
        .checked_add(if outbound { 12 } else { 16 })
        .ok_or(Ipv4HeaderLengthExceedsPacket)?;
    let address_end = address_offset
        .checked_add(4)
        .ok_or(Ipv4HeaderLengthExceedsPacket)?;
    let port_offset = tcp
        .offset
        .checked_add(if outbound { 0 } else { 2 })
        .ok_or(Nat44TcpHeaderTruncated)?;
    let port_end = port_offset.checked_add(2).ok_or(Nat44TcpHeaderTruncated)?;
    let tcp_checksum_offset = tcp.offset.checked_add(16).ok_or(Nat44TcpHeaderTruncated)?;
    let tcp_checksum_end = tcp_checksum_offset
        .checked_add(2)
        .ok_or(Nat44TcpHeaderTruncated)?;
    let old_octets = old_address.octets();
    let new_octets = new_address.octets();
    let old_high = u16::from_be_bytes([old_octets[0], old_octets[1]]);
    let old_low = u16::from_be_bytes([old_octets[2], old_octets[3]]);
    let new_high = u16::from_be_bytes([new_octets[0], new_octets[1]]);
    let new_low = u16::from_be_bytes([new_octets[2], new_octets[3]]);
    let ipv4_checksum = rfc1624_update(
        rfc1624_update(
            rfc1624_update(
                forwarding.old_checksum,
                forwarding.old_ttl_protocol,
                forwarding.new_ttl_protocol,
            ),
            old_high,
            new_high,
        ),
        old_low,
        new_low,
    );
    let tcp_checksum = rfc1624_update(
        rfc1624_update(
            rfc1624_update(tcp.checksum, old_high, new_high),
            old_low,
            new_low,
        ),
        old_port,
        new_port,
    );
    Ok(PacketDecision::Nat44Tcp(Nat44TcpRewriteDecision {
        forwarding,
        address_offset,
        address_end,
        new_address: new_octets,
        port_offset,
        port_end,
        new_port,
        tcp_checksum_offset,
        tcp_checksum_end,
        ipv4_checksum,
        tcp_checksum,
        transition,
        disposition,
        hairpin_destination: None,
    }))
}

#[derive(Clone, Copy)]
struct ValidatedNat44Udp {
    offset: usize,
    source_port: u16,
    destination_port: u16,
    checksum: u16,
}

/// The UDP form of [`validate_nat44_tcp_unfragmented`]: a fragment is
/// [`DropReason::Nat44UdpNonAtomicIpv4Unsupported`].
fn validate_nat44_unfragmented(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
) -> Result<(), DropReason> {
    let flags_fragment =
        packet::read_u16(frame, ipv4.header_offset + 6).ok_or(Ipv4HeaderLengthExceedsPacket)?;
    if flags_fragment & 0x3fff != 0 && !first_fragment(ipv4, flags_fragment) {
        return Err(Nat44UdpNonAtomicIpv4Unsupported);
    }
    Ok(())
}

fn validate_nat44_udp(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
) -> Result<ValidatedNat44Udp, DropReason> {
    let offset = ipv4
        .header_offset
        .checked_add(ipv4.header_len)
        .ok_or(Nat44UdpHeaderTruncated)?;
    let ipv4_end = ipv4
        .header_offset
        .checked_add(ipv4.total_len)
        .ok_or(Nat44UdpHeaderTruncated)?;
    let header_end = offset.checked_add(8).ok_or(Nat44UdpHeaderTruncated)?;
    if header_end > ipv4_end || frame.get(offset..header_end).is_none() {
        return Err(Nat44UdpHeaderTruncated);
    }
    let length = usize::from(packet::read_u16(frame, offset + 4).ok_or(Nat44UdpHeaderTruncated)?);
    if length < 8 {
        return Err(Nat44UdpLengthTooSmall);
    }
    let payload_len = ipv4.total_len - ipv4.header_len;
    if ipv4.first_fragment {
        // The UDP length covers the whole datagram, of which a first
        // fragment carries only a part: it must be longer than this part.
        if length <= payload_len {
            return Err(Nat44UdpLengthTooSmall);
        }
    } else if length > payload_len {
        return Err(Nat44UdpLengthExceedsIpv4Payload);
    }
    Ok(ValidatedNat44Udp {
        offset,
        source_port: packet::read_u16(frame, offset).ok_or(Nat44UdpHeaderTruncated)?,
        destination_port: packet::read_u16(frame, offset + 2).ok_or(Nat44UdpHeaderTruncated)?,
        checksum: packet::read_u16(frame, offset + 6).ok_or(Nat44UdpHeaderTruncated)?,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_nat44_udp_rewrite(
    ipv4: packet::ValidatedIpv4,
    udp: ValidatedNat44Udp,
    forwarding: Ipv4RewriteDecision,
    old_address: crate::Ipv4Address,
    new_address: crate::Ipv4Address,
    old_port: u16,
    new_port: u16,
    transition: Nat44UdpTransition,
    disposition: Nat44UdpDisposition,
) -> Result<PacketDecision, DropReason> {
    let outbound = matches!(transition, Nat44UdpTransition::Outbound(_));
    let address_offset = ipv4
        .header_offset
        .checked_add(if outbound { 12 } else { 16 })
        .ok_or(Ipv4HeaderLengthExceedsPacket)?;
    let address_end = address_offset
        .checked_add(4)
        .ok_or(Ipv4HeaderLengthExceedsPacket)?;
    let port_offset = udp
        .offset
        .checked_add(if outbound { 0 } else { 2 })
        .ok_or(Nat44UdpHeaderTruncated)?;
    let port_end = port_offset.checked_add(2).ok_or(Nat44UdpHeaderTruncated)?;
    let udp_checksum_offset = udp.offset.checked_add(6).ok_or(Nat44UdpHeaderTruncated)?;
    let udp_checksum_end = udp_checksum_offset
        .checked_add(2)
        .ok_or(Nat44UdpHeaderTruncated)?;
    let old_octets = old_address.octets();
    let new_octets = new_address.octets();
    let old_high = u16::from_be_bytes([old_octets[0], old_octets[1]]);
    let old_low = u16::from_be_bytes([old_octets[2], old_octets[3]]);
    let new_high = u16::from_be_bytes([new_octets[0], new_octets[1]]);
    let new_low = u16::from_be_bytes([new_octets[2], new_octets[3]]);
    let ipv4_checksum = rfc1624_update(
        rfc1624_update(
            rfc1624_update(
                forwarding.old_checksum,
                forwarding.old_ttl_protocol,
                forwarding.new_ttl_protocol,
            ),
            old_high,
            new_high,
        ),
        old_low,
        new_low,
    );
    let udp_checksum = if udp.checksum == 0 {
        0
    } else {
        let updated = rfc1624_update(
            rfc1624_update(
                rfc1624_update(udp.checksum, old_high, new_high),
                old_low,
                new_low,
            ),
            old_port,
            new_port,
        );
        if updated == 0 {
            0xffff
        } else {
            updated
        }
    };
    Ok(PacketDecision::Nat44Udp(Nat44UdpRewriteDecision {
        forwarding,
        address_offset,
        address_end,
        new_address: new_octets,
        port_offset,
        port_end,
        new_port,
        udp_checksum_offset,
        udp_checksum_end,
        ipv4_checksum,
        udp_checksum,
        transition,
        disposition,
        hairpin_destination: None,
    }))
}

fn nat44_udp_plan_error(error: Nat44UdpPlanError) -> (DropReason, Nat44UdpDisposition) {
    match error {
        Nat44UdpPlanError::MappingMiss => (Nat44UdpMappingMiss, Nat44UdpDisposition::MappingMiss),
        Nat44UdpPlanError::FilterDenied => {
            (Nat44UdpFilterDenied, Nat44UdpDisposition::FilterDenied)
        }
        Nat44UdpPlanError::MappingFull => {
            (Nat44UdpMappingTableFull, Nat44UdpDisposition::MappingFull)
        }
        Nat44UdpPlanError::PeerFull => (Nat44UdpPeerTableFull, Nat44UdpDisposition::PeerFull),
        Nat44UdpPlanError::PortExhausted => {
            (Nat44UdpPortExhausted, Nat44UdpDisposition::PortExhausted)
        }
        Nat44UdpPlanError::HostQuotaExceeded => (
            Nat44UdpHostQuotaExceeded,
            Nat44UdpDisposition::HostQuotaExceeded,
        ),
        Nat44UdpPlanError::HostPeerQuotaExceeded => (
            Nat44UdpHostPeerQuotaExceeded,
            Nat44UdpDisposition::HostPeerQuotaExceeded,
        ),
        Nat44UdpPlanError::ClockRegression => (
            Nat44UdpClockRegression,
            Nat44UdpDisposition::ClockRegression,
        ),
        Nat44UdpPlanError::IndexCorrupt
        | Nat44UdpPlanError::GenerationExhausted
        | Nat44UdpPlanError::StateRevisionExhausted => {
            (Nat44UdpConfigMismatch, Nat44UdpDisposition::ConfigMismatch)
        }
    }
}

fn nat44_udp_drop<T: TraceSink>(
    ingress: IfId,
    reason: DropReason,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    trace.record(TraceEvent::Nat44Udp {
        ingress,
        disposition: Nat44UdpDisposition::Rejected { reason },
    });
    Err(reason)
}

fn require_nat44_udp_runtime<'runtime, 'storage, T: TraceSink>(
    snapshot: &ForwardingSnapshot<'_>,
    config: &Nat44UdpConfig,
    runtime: &'runtime mut Option<&mut Nat44UdpRuntime<'storage>>,
    ingress: IfId,
    trace: &mut T,
) -> Result<&'runtime mut Nat44UdpRuntime<'storage>, DropReason> {
    if !config.authority_matches(snapshot) {
        if let Some(runtime) = runtime.as_deref_mut() {
            runtime.record_config_mismatch();
        }
        trace.record(TraceEvent::Nat44Udp {
            ingress,
            disposition: Nat44UdpDisposition::ConfigMismatch,
        });
        return Err(Nat44UdpConfigMismatch);
    }
    let Some(runtime) = runtime.as_deref_mut() else {
        trace.record(TraceEvent::Nat44Udp {
            ingress,
            disposition: Nat44UdpDisposition::Rejected {
                reason: Nat44UdpRuntimeUnavailable,
            },
        });
        return Err(Nat44UdpRuntimeUnavailable);
    };
    if runtime.config() != *config {
        runtime.record_config_mismatch();
        trace.record(TraceEvent::Nat44Udp {
            ingress,
            disposition: Nat44UdpDisposition::ConfigMismatch,
        });
        return Err(Nat44UdpConfigMismatch);
    }
    Ok(runtime)
}

fn observe_nat_candidate_if_present<T: TraceSink>(
    snapshot: &ForwardingSnapshot<'_>,
    config: &Nat44UdpConfig,
    runtime: &mut Option<&mut Nat44UdpRuntime<'_>>,
    now: MonotonicMillis,
    ingress: IfId,
    trace: &mut T,
) -> Result<(), DropReason> {
    if runtime.is_none() {
        return Ok(());
    }
    let runtime = require_nat44_udp_runtime(snapshot, config, runtime, ingress, trace)?;
    if let Err(error) = runtime.observe_now(now.0) {
        let (reason, disposition) = nat44_udp_plan_error(error);
        trace.record(TraceEvent::Nat44Udp {
            ingress,
            disposition,
        });
        return Err(reason);
    }
    Ok(())
}

fn reject_combined_realm_mismatch<T: TraceSink>(
    ingress: IfId,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    if let Some(runtime) = nat44_udp.as_deref_mut() {
        runtime.record_config_mismatch();
    }
    if let Some(runtime) = nat44_tcp.as_deref_mut() {
        runtime.record_config_mismatch();
    }
    trace.record(TraceEvent::Nat44Udp {
        ingress,
        disposition: Nat44UdpDisposition::ConfigMismatch,
    });
    trace.record(TraceEvent::Nat44Tcp {
        ingress,
        disposition: Nat44TcpDisposition::ConfigMismatch,
    });
    Err(Nat44CombinedRealmMismatch)
}

fn nat44_tcp_plan_error(error: Nat44TcpPlanError) -> (DropReason, Nat44TcpDisposition) {
    match error {
        Nat44TcpPlanError::MappingMiss => (Nat44TcpMappingMiss, Nat44TcpDisposition::MappingMiss),
        Nat44TcpPlanError::SessionMiss => (Nat44TcpSessionMiss, Nat44TcpDisposition::SessionMiss),
        Nat44TcpPlanError::InvalidInitialFlags => (
            Nat44TcpInvalidInitialFlags,
            Nat44TcpDisposition::InvalidInitialFlags,
        ),
        Nat44TcpPlanError::MappingFull => {
            (Nat44TcpMappingTableFull, Nat44TcpDisposition::MappingFull)
        }
        Nat44TcpPlanError::SessionFull => {
            (Nat44TcpSessionTableFull, Nat44TcpDisposition::SessionFull)
        }
        Nat44TcpPlanError::PortExhausted => {
            (Nat44TcpPortExhausted, Nat44TcpDisposition::PortExhausted)
        }
        Nat44TcpPlanError::ClockRegression => (
            Nat44TcpClockRegression,
            Nat44TcpDisposition::ClockRegression,
        ),
        Nat44TcpPlanError::InboundRemoteQuotaExceeded => (
            Nat44TcpInboundRemoteQuotaExceeded,
            Nat44TcpDisposition::InboundRemoteQuotaExceeded,
        ),
        Nat44TcpPlanError::HostQuotaExceeded => (
            Nat44TcpHostQuotaExceeded,
            Nat44TcpDisposition::HostQuotaExceeded,
        ),
        Nat44TcpPlanError::HostSessionQuotaExceeded => (
            Nat44TcpHostSessionQuotaExceeded,
            Nat44TcpDisposition::HostSessionQuotaExceeded,
        ),
        Nat44TcpPlanError::IndexCorrupt
        | Nat44TcpPlanError::GenerationExhausted
        | Nat44TcpPlanError::StateRevisionExhausted => {
            (Nat44TcpConfigMismatch, Nat44TcpDisposition::ConfigMismatch)
        }
    }
}

fn nat44_tcp_drop<T: TraceSink>(
    ingress: IfId,
    reason: DropReason,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    trace.record(TraceEvent::Nat44Tcp {
        ingress,
        disposition: Nat44TcpDisposition::Rejected { reason },
    });
    Err(reason)
}

fn require_nat44_tcp_runtime<'runtime, 'storage, T: TraceSink>(
    snapshot: &ForwardingSnapshot<'_>,
    config: &Nat44TcpConfig,
    runtime: &'runtime mut Option<&mut Nat44TcpRuntime<'storage>>,
    ingress: IfId,
    trace: &mut T,
) -> Result<&'runtime mut Nat44TcpRuntime<'storage>, DropReason> {
    if !config.authority_matches(snapshot) {
        if let Some(runtime) = runtime.as_deref_mut() {
            runtime.record_config_mismatch();
        }
        trace.record(TraceEvent::Nat44Tcp {
            ingress,
            disposition: Nat44TcpDisposition::ConfigMismatch,
        });
        return Err(Nat44TcpConfigMismatch);
    }
    let Some(runtime) = runtime.as_deref_mut() else {
        trace.record(TraceEvent::Nat44Tcp {
            ingress,
            disposition: Nat44TcpDisposition::Rejected {
                reason: Nat44TcpRuntimeUnavailable,
            },
        });
        return Err(Nat44TcpRuntimeUnavailable);
    };
    if runtime.config() != *config {
        runtime.record_config_mismatch();
        trace.record(TraceEvent::Nat44Tcp {
            ingress,
            disposition: Nat44TcpDisposition::ConfigMismatch,
        });
        return Err(Nat44TcpConfigMismatch);
    }
    Ok(runtime)
}

fn observe_nat44_tcp_candidate_if_present<T: TraceSink>(
    snapshot: &ForwardingSnapshot<'_>,
    config: &Nat44TcpConfig,
    runtime: &mut Option<&mut Nat44TcpRuntime<'_>>,
    now: MonotonicMillis,
    ingress: IfId,
    trace: &mut T,
) -> Result<(), DropReason> {
    if runtime.is_none() {
        return Ok(());
    }
    let runtime = require_nat44_tcp_runtime(snapshot, config, runtime, ingress, trace)?;
    if let Err(error) = runtime.observe_now(now.0) {
        let (reason, disposition) = nat44_tcp_plan_error(error);
        trace.record(TraceEvent::Nat44Tcp {
            ingress,
            disposition,
        });
        return Err(reason);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decide_icmpv4_error<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    selected_destination_route: Option<Route>,
    kind: Icmpv4ErrorKind,
    header_value: u32,
    runtime: &mut Icmpv4ErrorRuntime<'_>,
    now: MonotonicMillis,
    trace: &mut T,
) -> Icmpv4ErrorDisposition {
    if !runtime.policy().generates(kind) {
        return runtime.record_suppression(Icmpv4ErrorDisposition::GenerationDisabled { kind });
    }
    if !runtime.observe_decision(now) {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::ClockRegression);
    }
    if !icmp_error_source_is_host(snapshot, ipv4.source) {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::SourceNotUnicast);
    }
    // An error about the router's own packet goes back to it only through the
    // kernel's interface; anything else claiming a local source is not answered.
    if snapshot.is_local_ipv4(ipv4.source) && !snapshot.is_kernel_ingress(ingress) {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::SourceIsLocal);
    }

    let destination_octets = ipv4.destination.octets();
    if (destination_octets[0] & 0xf0) == 0xe0 {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::DestinationMulticast);
    }
    if destination_octets == [255; 4] {
        return runtime
            .record_suppression(Icmpv4TimeExceededDisposition::DestinationLimitedBroadcast);
    }
    if let Some(selected) = selected_destination_route {
        if selected.is_connected_network_address(ipv4.destination) {
            return runtime
                .record_suppression(Icmpv4TimeExceededDisposition::DestinationNetworkAddress);
        }
        if selected.is_connected_directed_broadcast(ipv4.destination) {
            return runtime
                .record_suppression(Icmpv4TimeExceededDisposition::DestinationDirectedBroadcast);
        }
    }
    if frame.first().is_some_and(|first| first & 1 != 0) {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::EthernetDestinationGroup);
    }

    let flags_fragment = match packet::read_u16(frame, ipv4.header_offset + 6) {
        Some(value) => value,
        None => {
            return runtime.record_suppression(Icmpv4TimeExceededDisposition::NonInitialFragment);
        }
    };
    if flags_fragment & 0x1fff != 0 {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::NonInitialFragment);
    }
    if ipv4.protocol == 1 {
        let type_offset = ipv4.header_offset + ipv4.header_len;
        let Some(icmp_type) = frame.get(type_offset).copied() else {
            return runtime.record_suppression(Icmpv4TimeExceededDisposition::IcmpTypeMissing);
        };
        if matches!(icmp_type, 3 | 4 | 5 | 11 | 12) {
            return runtime.record_suppression(Icmpv4TimeExceededDisposition::IcmpErrorMessage);
        }
    }

    // A datagram the link truncated (Parameter Problem about its Total
    // Length) is quoted as far as it was received.
    let quote_end = (ipv4.header_offset + ipv4.total_len).min(frame.len());
    if snapshot.is_kernel_ingress(ingress) {
        return schedule_kernel_icmpv4_error(
            snapshot,
            ingress,
            frame,
            ipv4,
            &frame[ipv4.header_offset..quote_end],
            kind,
            header_value,
            runtime,
            now,
        );
    }
    schedule_reverse_icmpv4_error(
        snapshot,
        ipv4.source,
        frame[ipv4.header_offset + 1],
        &frame[ipv4.header_offset..quote_end],
        kind,
        header_value,
        runtime,
        now,
        trace,
    )
}

/// Routes an ICMPv4 error of `kind` about `original_ipv4` back to its
/// `original_source` and queues it: the reverse route, the egress binding,
/// the reverse neighbor (static, then fresh dynamic; a miss queues only an
/// ARP Request), then the generated-ICMPv4 limiter. The caller has already
/// applied the RFC 1812 §4.3.2.7 suppression rules. `header_value` is the
/// Next-Hop MTU of a Fragmentation Needed error, the pointer of a
/// Parameter Problem, or the gateway address of a Redirect (ignored for
/// other kinds).
/// The quote is cut so the error fits the MTU of the reverse egress.
#[allow(clippy::too_many_arguments)]
pub(crate) fn schedule_reverse_icmpv4_error<T: TraceSink>(
    snapshot: &ForwardingSnapshot<'_>,
    original_source: crate::Ipv4Address,
    original_tos: u8,
    original_ipv4: &[u8],
    kind: Icmpv4ErrorKind,
    header_value: u32,
    runtime: &mut Icmpv4ErrorRuntime<'_>,
    now: MonotonicMillis,
    trace: &mut T,
) -> Icmpv4ErrorDisposition {
    let Some(reverse_route) = snapshot.route_lookup(original_source) else {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::ReverseRouteMiss);
    };
    let reverse_egress = reverse_route.egress();
    let Some(interface) = snapshot.interface(reverse_egress) else {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::ReverseInterfaceMiss {
            egress: reverse_egress,
        });
    };
    let Some(binding) = snapshot.local_binding_on(reverse_egress) else {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::ReverseBindingMiss {
            egress: reverse_egress,
        });
    };
    let target = reverse_route.next_hop().unwrap_or(original_source);
    if reverse_target_forbidden(snapshot, reverse_egress, target, binding.address) {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::ReverseTargetForbidden {
            egress: reverse_egress,
            target,
        });
    }

    let static_neighbor = snapshot.static_neighbor(reverse_egress, target);
    let destination_mac = if let Some(neighbor) = static_neighbor {
        neighbor.mac
    } else if snapshot.wraps_frames(reverse_egress) {
        // Wrapped when it is sent: the FE puts generated frames in the tunnel or
        // session.
        crate::MacAddress([0; 6])
    } else {
        // The control side may resolve it, so that a later error goes out.
        trace.record(TraceEvent::NeighborMissing {
            egress: reverse_egress,
            target,
        });
        return runtime.record_suppression(
            Icmpv4TimeExceededDisposition::ReverseNeighborUnresolved {
                egress: reverse_egress,
                target,
            },
        );
    };

    runtime.schedule(
        Icmpv4ErrorAction::new_with_kind(
            kind,
            reverse_egress,
            interface.mac,
            destination_mac,
            binding.address,
            original_source,
            original_tos,
            snapshot.ipv4_origin.default_ttl(),
            original_ipv4,
        )
        .with_next_hop_mtu(header_value as u16)
        .with_pointer(header_value as u8)
        .with_gateway(crate::Ipv4Address::from_octets(header_value.to_be_bytes()))
        .fit_egress_mtu(interface.mtu),
        now,
    )
}

/// Queues an ICMPv4 error about a packet the router's own stack sent, back through
/// the kernel's interface it came from. Its source is the packet's destination:
/// every router address is the kernel's own, and Linux discards a packet from one
/// of its own addresses.
#[allow(clippy::too_many_arguments)]
fn schedule_kernel_icmpv4_error(
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
    quote: &[u8],
    kind: Icmpv4ErrorKind,
    header_value: u32,
    runtime: &mut Icmpv4ErrorRuntime<'_>,
    now: MonotonicMillis,
) -> Icmpv4ErrorDisposition {
    let Some(interface) = snapshot.interface(ingress) else {
        return runtime.record_suppression(Icmpv4TimeExceededDisposition::ReverseInterfaceMiss {
            egress: ingress,
        });
    };
    let mut kernel_mac = [0; 6];
    kernel_mac.copy_from_slice(&frame[6..12]);
    runtime.schedule(
        Icmpv4ErrorAction::new_with_kind(
            kind,
            ingress,
            interface.mac,
            crate::MacAddress(kernel_mac),
            ipv4.destination,
            ipv4.source,
            frame[ipv4.header_offset + 1],
            snapshot.ipv4_origin.default_ttl(),
            quote,
        )
        .with_next_hop_mtu(header_value as u16)
        .with_pointer(header_value as u8)
        .with_gateway(crate::Ipv4Address::from_octets(header_value.to_be_bytes()))
        .fit_egress_mtu(interface.mtu),
        now,
    )
}

/// Whether `ingress` is the outside interface of a NAT realm (cold).
#[cold]
#[inline(never)]
fn is_nat_outside(
    ingress: IfId,
    udp: Option<&Nat44UdpConfig>,
    tcp: Option<&Nat44TcpConfig>,
    icmp: Option<&Nat44IcmpConfig>,
) -> bool {
    udp.is_some_and(|config| config.outside() == ingress)
        || tcp.is_some_and(|config| config.outside() == ingress)
        || icmp.is_some_and(|config| config.outside() == ingress)
}

/// RFC 1812 §5.2.7.2 Redirect for Host (Type 5, Code 1) about a plain
/// forward that leaves through its ingress interface (the caller checked).
/// A Redirect is sent only when all of these hold:
///
/// - the ingress interface is not a NAT realm's outside interface (the
///   router never tells the outside about first hops behind it);
/// - the source's route is the ingress interface's own connected route
///   (the route the ingress address itself selects, with no gateway), so
///   the source and the router share one logical subnet and the error's
///   source address (the ingress address, chosen by the reverse route)
///   belongs to the destination's subnet as §5.2.7.2 requires; a wider
///   direct route that merely covers the address does not count;
/// - the next hop (the route's gateway, or the destination of a direct
///   route) is on that same subnet, is not the source itself, and is not
///   one of the router's own addresses;
/// - the datagram has no source route option: a datagram with any IPv4
///   option is never forwarded (`IPV4_OPTIONS_UNSUPPORTED`), so this path
///   only sees option-free headers;
/// - the Redirect limiter (class 3 of the ingress egress) admits it, read
///   before any reverse route or neighbor work; then the generic error
///   rules (switch, suppression of §4.3.2.7, reverse route and a *known*
///   reverse neighbor: a Redirect never starts an ARP Request).
///
/// The gateway field is the next hop. The datagram is forwarded as usual.
/// Cold: only same-interface forwards pay the route lookups.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn redirect_to_better_first_hop<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    nat_outside: bool,
    icmpv4_errors: &mut Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    trace: &mut T,
) {
    // The router's own packets get no Redirect: the kernel has one route, the TUN.
    if nat_outside || snapshot.is_kernel_ingress(ingress) {
        return;
    }
    let Some((runtime, now)) = icmpv4_errors.as_mut() else {
        return;
    };
    let Ok(ipv4) = validate_ipv4_frame(frame) else {
        return;
    };
    if ipv4.header_len > 20 {
        return;
    }
    let Some(route) = snapshot.route_lookup(ipv4.destination) else {
        return;
    };
    let gateway = route.next_hop().unwrap_or(ipv4.destination);
    let Some(binding) = snapshot.local_binding_on(ingress) else {
        return;
    };
    let Some(source_subnet) = snapshot.route_lookup(ipv4.source) else {
        return;
    };
    if route.egress() != ingress
        || source_subnet.egress() != ingress
        || source_subnet.next_hop().is_some()
        || snapshot.route_lookup(binding.address) != Some(source_subnet)
        || !source_subnet.matches(gateway)
        || gateway == ipv4.source
        || snapshot.is_local_ipv4(gateway)
    {
        return;
    }
    let kind = Icmpv4ErrorKind::RedirectHost;
    // The limiter pre-check runs only for a datagram the §4.3.2.7 header
    // rules admit (a pure check, no counters), so a later fragment, an ICMP
    // error, or a group destination is counted under its own suppression
    // by `decide_icmpv4_error`, never as RateLimited/Pending.
    let refusal = if runtime.policy().generates(kind)
        && icmp_error_candidate_eligible(frame, snapshot, ipv4, Some(route))
    {
        runtime.limiter_refusal(kind, ingress, *now)
    } else {
        None
    };
    let disposition = match refusal {
        Some(refusal) => runtime.record_suppression(refusal),
        _ => decide_icmpv4_error(
            frame,
            snapshot,
            ingress,
            ipv4,
            Some(route),
            kind,
            u32::from_be_bytes(gateway.octets()),
            runtime,
            *now,
            trace,
        ),
    };
    trace.record(TraceEvent::Icmpv4RedirectDisposition {
        ingress,
        disposition,
    });
}

fn icmp_error_source_is_host(
    snapshot: &ForwardingSnapshot<'_>,
    source: crate::Ipv4Address,
) -> bool {
    let octets = source.octets();
    octets[0] != 0
        && octets[0] != 127
        && octets[0] < 224
        && !snapshot.route_lookup(source).is_some_and(|selected| {
            selected.is_connected_network_address(source)
                || selected.is_connected_directed_broadcast(source)
        })
}

fn icmp_error_candidate_eligible(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ipv4: packet::ValidatedIpv4,
    selected_destination_route: Option<Route>,
) -> bool {
    if !icmp_error_source_is_host(snapshot, ipv4.source) || snapshot.is_local_ipv4(ipv4.source) {
        return false;
    }
    let destination = ipv4.destination.octets();
    if (destination[0] & 0xf0) == 0xe0 || destination == [255; 4] {
        return false;
    }
    if selected_destination_route.is_some_and(|route| {
        route.is_connected_network_address(ipv4.destination)
            || route.is_connected_directed_broadcast(ipv4.destination)
    }) || frame.first().is_some_and(|first| first & 1 != 0)
    {
        return false;
    }
    let Some(flags_fragment) = packet::read_u16(frame, ipv4.header_offset + 6) else {
        return false;
    };
    if flags_fragment & 0x1fff != 0 {
        return false;
    }
    if ipv4.protocol == 1 {
        let Some(icmp_type) = frame.get(ipv4.header_offset + ipv4.header_len).copied() else {
            return false;
        };
        if matches!(icmp_type, 3 | 4 | 5 | 11 | 12) {
            return false;
        }
    }
    true
}

fn reverse_target_forbidden(
    snapshot: &ForwardingSnapshot<'_>,
    egress: IfId,
    target: crate::Ipv4Address,
    local: crate::Ipv4Address,
) -> bool {
    let octets = target.octets();
    octets[0] == 0
        || octets[0] == 127
        || octets[0] >= 224
        || octets == [255; 4]
        || target == local
        || snapshot.is_local_ipv4(target)
        || snapshot.is_connected_boundary(egress, target)
}

/// The input firewall (INPUT-FW) for a datagram addressed to the router:
/// `Ok` to go on to the local decision, else the silent drop. One branch
/// without rules and with the `accept` default (the RFC behavior); never
/// reached by transit or NAT traffic. `firewall` (the worker's forward
/// firewall runtime, present in production) only counts the rule tests.
#[inline]
fn input_firewall_admits<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    transport_readable: bool,
    firewall: Option<&mut FirewallRuntime<'_>>,
    trace: &mut T,
) -> Result<(), DropReason> {
    if snapshot.input_firewall_rules.is_empty()
        && snapshot.input_firewall_default == crate::InputFirewallAction::Accept
    {
        return Ok(());
    }
    judge_input_firewall(
        frame,
        snapshot,
        ingress,
        ipv4,
        transport_readable,
        firewall,
        trace,
    )
}

/// Walks the input rules that can match the datagram's ingress and
/// protocol class (the owner's per-ingress lists; every rule for a snapshot
/// borrowed without an owner), at most [`crate::INPUT_FIREWALL_MAX_RULES`]
/// tests, no allocation, and counts them as
/// `firewall.input_rule_evaluations`. The transport selector is the ICMP
/// type or the TCP/UDP destination port of a whole datagram or a first
/// fragment; a later fragment, a datagram the link truncated
/// (`transport_readable` false), or a header too short to hold it has none,
/// and then a rule that needs one matches only if it denies (fail closed):
/// the deny is attributed to the first such deny rule in first-match order.
#[cold]
#[inline(never)]
fn judge_input_firewall<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    transport_readable: bool,
    mut firewall: Option<&mut FirewallRuntime<'_>>,
    trace: &mut T,
) -> Result<(), DropReason> {
    let transport = if transport_readable {
        input_firewall_transport(frame, ipv4)
    } else {
        None
    };
    let packet = crate::firewall::InputFirewallPacket {
        ingress,
        source: ipv4.source,
        destination: ipv4.destination,
        protocol: ipv4.protocol,
        transport,
    };
    let (verdict, tests) = crate::firewall::evaluate_input_firewall(
        snapshot.input_firewall_rules,
        snapshot
            .index
            .filter(|_| snapshot.input_firewall_indexed)
            .map(ForwardingIndex::input_firewall),
        snapshot.input_firewall_default,
        &packet,
    );
    if let Some(runtime) = firewall.as_deref_mut() {
        runtime.record_input_rule_evaluations(tests);
    }
    let (rule, reason) = match verdict {
        crate::firewall::InputFirewallVerdict::Accept => return Ok(()),
        crate::firewall::InputFirewallVerdict::DeniedByRule(rule) => {
            (Some(rule), Ipv4InputFirewallRuleDenied)
        }
        crate::firewall::InputFirewallVerdict::DeniedByDefault => {
            (None, Ipv4InputFirewallDefaultDenied)
        }
    };
    if !transport_readable {
        if let Some(runtime) = firewall {
            runtime.record_input_truncated_denied();
        }
    }
    trace.record(TraceEvent::Ipv4InputFirewallDenied {
        ingress,
        source: ipv4.source,
        rule,
        transport_header: transport.is_some(),
    });
    Err(reason)
}

/// The ICMP type or TCP/UDP destination port of a whole datagram or first
/// fragment, inside its Total Length; `None` for a later fragment, a short
/// header, or another protocol.
fn input_firewall_transport(frame: &[u8], ipv4: packet::ValidatedIpv4) -> Option<u16> {
    let flags_fragment = packet::read_u16(frame, ipv4.header_offset + 6)?;
    if flags_fragment & 0x1fff != 0 {
        return None;
    }
    let start = ipv4.header_offset.checked_add(ipv4.header_len)?;
    let end = ipv4.header_offset.checked_add(ipv4.total_len)?;
    let transport = frame.get(start..end)?;
    match ipv4.protocol {
        1 => transport.first().map(|&kind| u16::from(kind)),
        6 | 17 => transport
            .get(2..4)
            .map(|port| u16::from_be_bytes([port[0], port[1]])),
        _ => None,
    }
}

/// [`decide_local_ipv4`], then the ICMP-ERR error its drop asks for:
/// Protocol Unreachable, the router's own UDP Port Unreachable, or a
/// Parameter Problem about malformed options (RFC 1812 §§4.3.3.5,
/// 5.2.7.1). Every RFC 1812 §4.3.2.7 suppression, the per-kind switch, the
/// reverse route and neighbor, and the class-0 limiter apply as for every
/// other generated error. A datagram addressed to the router passes no
/// forward firewall; the input firewall (`[firewall.input]`, INPUT-FW)
/// judges it first, and a denied datagram gets no Echo Reply and no error
/// whatever the switches say (input deny wins). With the default input
/// policy (accept) these errors answer on every router address, so they
/// show the router's presence and its (lack of) services to anyone who can
/// reach an address.
#[allow(clippy::too_many_arguments)]
fn decide_local_ipv4_with_errors<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    icmpv4_errors: &mut Option<(&mut Icmpv4ErrorRuntime<'_>, MonotonicMillis)>,
    firewall: Option<&mut FirewallRuntime<'_>>,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    input_firewall_admits(frame, snapshot, ingress, ipv4, true, firewall, trace)?;
    if snapshot.local_to_control {
        return Ok(PacketDecision::ConsumeIpv4Local);
    }
    // Without a Port Unreachable to send, the UDP checksum is not read: a
    // flood of UDP to a router address costs no payload pass.
    let udp_checksum = icmpv4_errors.as_ref().is_some_and(|(runtime, _)| {
        runtime
            .policy()
            .generates(Icmpv4ErrorKind::DestinationUnreachableLocalPort)
    });
    let decided = decide_local_ipv4(frame, snapshot, ingress, ipv4, udp_checksum, trace);
    let Err(reason) = decided else {
        return decided;
    };
    let Some((runtime, now)) = icmpv4_errors.as_mut() else {
        return decided;
    };
    let (kind, header_value) = match reason {
        Ipv4LocalProtocolUnreachable => (Icmpv4ErrorKind::DestinationUnreachableProtocol, 0),
        Ipv4LocalUdpPortUnreachable => (Icmpv4ErrorKind::DestinationUnreachableLocalPort, 0),
        Ipv4OptionsUnsupported => match ipv4_option_check(frame, snapshot, ipv4, true) {
            Ipv4OptionCheck::Invalid {
                pointer: Some(pointer),
            } => (Icmpv4ErrorKind::ParameterProblem, u32::from(pointer)),
            _ => return decided,
        },
        _ => return decided,
    };
    let disposition = decide_icmpv4_error(
        frame,
        snapshot,
        ingress,
        ipv4,
        None,
        kind,
        header_value,
        runtime,
        *now,
        trace,
    );
    trace.record(if kind == Icmpv4ErrorKind::ParameterProblem {
        TraceEvent::Icmpv4ParameterProblemDisposition {
            ingress,
            disposition,
        }
    } else {
        TraceEvent::Icmpv4DestinationUnreachableDisposition {
            ingress,
            disposition,
        }
    });
    decided
}

/// A datagram addressed to the router that is not ICMP (ICMP-ERR). The
/// router runs no UDP or TCP service and implements no other protocol:
///
/// - a fragment (no reassembly, ICMP4-006) is consumed as before, without
///   an error (the protocol port of a later fragment is unknown);
/// - UDP is checked like a host would (RFC 1122 §4.1.3.4: a truncated
///   header, a length outside the IPv4 payload, or a nonzero invalid
///   checksum is a silent drop) and then refused as Port Unreachable. The
///   checksum is verified only when `udp_checksum` (a Port Unreachable can
///   be sent): otherwise every UDP datagram with a valid header is
///   `IPV4_LOCAL_UDP_PORT_UNREACHABLE`, answered or not;
/// - TCP is a silent drop, a deliberate deviation (a closed TCP port
///   answers with RST, RFC 793 §3.4, which the router does not originate);
/// - every other protocol is Protocol Unreachable.
fn decide_local_transport(
    frame: &[u8],
    ipv4: packet::ValidatedIpv4,
    flags_fragment: u16,
    udp_checksum: bool,
) -> Result<PacketDecision, DropReason> {
    if flags_fragment & 0x3fff != 0 {
        return Ok(PacketDecision::ConsumeIpv4Local);
    }
    match ipv4.protocol {
        6 => Err(Ipv4LocalTcpUnsupported),
        17 => {
            let udp = validate_nat44_udp(frame, ipv4).map_err(|_| Ipv4LocalUdpInvalid)?;
            if udp_checksum && udp.checksum != 0 && !udp_checksum_valid(frame, ipv4, udp.offset) {
                return Err(Ipv4LocalUdpInvalid);
            }
            Err(Ipv4LocalUdpPortUnreachable)
        }
        _ => Err(Ipv4LocalProtocolUnreachable),
    }
}

/// The result of walking the options of an IPv4 header (ICMP-ERR).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ipv4OptionCheck {
    /// Every option is well formed. The datagram is refused as
    /// `IPV4_OPTIONS_UNSUPPORTED` either way (option processing is not
    /// implemented); only an invalid one gets a Parameter Problem.
    WellFormed,
    /// A Parameter Problem: `pointer` is the offending octet in the IPv4
    /// header, or `None` when the error cannot be sent because a
    /// well-formed source route precedes the problem (RFC 1812 §4.3.2.6:
    /// the error would need the reversed route).
    Invalid { pointer: Option<u8> },
}

/// Walks the options of an option-bearing IPv4 header (at most 40 octets,
/// cold: the datagram is refused either way). Problems, in walk order:
///
/// - an option without room for its length octet: pointer at the option
///   type; a length below 2 or past the header: pointer at the length
///   (RFC 791 §3.1, RFC 1812 §4.3.3.5);
/// - Record Route (7), Loose (131) or Strict (137) Source Route whose
///   length is below 3 or not 3 plus whole addresses: pointer at the
///   length; whose pointer octet is below 4: pointer at it. Timestamp (68)
///   shorter than 4 octets: pointer at the length; with a pointer octet
///   below 5: pointer at it (RFC 791 §3.1);
/// - a second source route option: pointer at its first octet (RFC 1812
///   §5.2.4.1);
/// - a Strict Source and Record Route in a datagram whose destination is
///   none of the router's addresses (on any interface): pointer at the
///   destination address, 16 (RFC 1812 §5.2.2). `local` is the local
///   decision; a NAT public address it leaves to NAT counts as the router too.
fn ipv4_option_check(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ipv4: packet::ValidatedIpv4,
    local: bool,
) -> Ipv4OptionCheck {
    let for_router = local || snapshot.is_local_ipv4(ipv4.destination);
    let Some(header) = frame.get(ipv4.header_offset..ipv4.header_offset + ipv4.header_len) else {
        return Ipv4OptionCheck::WellFormed;
    };
    let mut offset = 20;
    let mut source_route = false;
    let invalid = |pointer: usize, source_route: bool| Ipv4OptionCheck::Invalid {
        pointer: (!source_route).then_some(pointer as u8),
    };
    while offset < header.len() {
        let option = header[offset];
        match option {
            0 => break,
            1 => {
                offset += 1;
                continue;
            }
            _ => {}
        }
        let Some(&length) = header.get(offset + 1) else {
            return invalid(offset, source_route);
        };
        let length = usize::from(length);
        if length < 2 || offset + length > header.len() {
            return invalid(offset + 1, source_route);
        }
        if matches!(option, 7 | 131 | 137) {
            if length < 3 || (length - 3) % 4 != 0 {
                return invalid(offset + 1, source_route);
            }
            if header[offset + 2] < 4 {
                return invalid(offset + 2, source_route);
            }
        }
        if option == 68 {
            if length < 4 {
                return invalid(offset + 1, source_route);
            }
            if header[offset + 2] < 5 {
                return invalid(offset + 2, source_route);
            }
        }
        if matches!(option, 131 | 137) {
            if source_route {
                return Ipv4OptionCheck::Invalid {
                    pointer: Some(offset as u8),
                };
            }
            if option == 137 && !for_router {
                return Ipv4OptionCheck::Invalid { pointer: Some(16) };
            }
            source_route = true;
        }
        offset += length;
    }
    Ipv4OptionCheck::WellFormed
}

/// Whether an error about a header problem of a datagram that is not
/// addressed to the router may be sent (ICMP-ERR): only when the datagram
/// has a route and no NAT gate refuses its crossing (outside to inside),
/// so the error never reveals what the route or the NAT would hide. A
/// forward firewall evaluates whole, option-free datagrams only, so with
/// one these problems stay silent (the callers check).
fn transit_error_allowed(
    ingress: IfId,
    selected_route: Option<Route>,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
) -> bool {
    let Some(route) = selected_route else {
        return false;
    };
    !(nat44_udp_config
        .is_some_and(|config| ingress == config.outside() && route.egress() == config.inside())
        || nat44_tcp_config
            .is_some_and(|config| ingress == config.outside() && route.egress() == config.inside()))
}

/// RFC 1812 §5.2.2: a datagram whose Total Length is longer than the link
/// delivered SHOULD get a Parameter Problem whose pointer is the Total
/// Length field (2); it is still discarded as
/// `IPV4_TOTAL_LENGTH_EXCEEDS_PACKET`. Only for a header whose version,
/// IHL, and checksum are valid (the checksum is checked here, after the
/// length), whose addresses pass the common ingress checks, and that is
/// addressed to the router or, without a forward firewall, has a route
/// [`transit_error_allowed`]. The quote is what was received.
#[allow(clippy::too_many_arguments)]
fn truncated_parameter_problem<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    firewall: bool,
    nat44_udp_config: Option<&Nat44UdpConfig>,
    nat44_tcp_config: Option<&Nat44TcpConfig>,
    runtime: &mut Icmpv4ErrorRuntime<'_>,
    now: MonotonicMillis,
    input_firewall: Option<&mut FirewallRuntime<'_>>,
    trace: &mut T,
) {
    let Some(ipv4) = packet::validate_truncated_ipv4_header(frame) else {
        return;
    };
    if validate_ipv4_ingress(snapshot, ingress, ipv4).is_err() {
        return;
    }
    // A datagram to the NAT public address with a firewall would be a NAT
    // inbound candidate the firewall judges: stay silent like transit. On
    // purpose for every protocol (not only the UDP/TCP/ICMP-reply inbound
    // candidates): a truncated datagram has no reliable transport header,
    // and silence is the fail-closed answer.
    if firewall
        && (nat44_udp_config.is_some_and(|config| ipv4.destination == config.public_address())
            || nat44_tcp_config.is_some_and(|config| ipv4.destination == config.public_address()))
    {
        return;
    }
    let local = snapshot.is_ipv4_for_router(
        ingress,
        ipv4.destination,
        // ICMP NAT has nothing to say about a truncated datagram: only UDP and TCP
        // to the public address are NAT's here.
        nat_public_destination(ipv4, nat44_udp_config, nat44_tcp_config, None),
    );
    // With the forward firewall on, the router's own addresses are behind it
    // (`rt-default`) and a truncated datagram has no transport header to judge:
    // stay silent, as for transit, so the answer does not tell which addresses
    // are the router's.
    if local && firewall {
        return;
    }
    // INPUT-FW: a truncated datagram has no reliable transport header, so
    // the input policy judges it without one; a deny is silent (the drop
    // stays `IPV4_TOTAL_LENGTH_EXCEEDS_PACKET`).
    if local
        && input_firewall_admits(frame, snapshot, ingress, ipv4, false, input_firewall, trace)
            .is_err()
    {
        return;
    }
    let selected_route = if local {
        None
    } else {
        let selected_route = snapshot.destination_route(ipv4.destination);
        if selected_route.is_some_and(|route| route.egress() == IfId::DISCARD) {
            return;
        }
        let selected_route = selected_route.filter(|route| route.egress() != IfId::REJECT);
        if firewall
            || validate_ipv4_forward_destination(ipv4, selected_route).is_err()
            || !transit_error_allowed(ingress, selected_route, nat44_udp_config, nat44_tcp_config)
        {
            return;
        }
        selected_route
    };
    let disposition = decide_icmpv4_error(
        frame,
        snapshot,
        ingress,
        ipv4,
        selected_route,
        Icmpv4ErrorKind::ParameterProblem,
        2,
        runtime,
        now,
        trace,
    );
    trace.record(TraceEvent::Icmpv4ParameterProblemDisposition {
        ingress,
        disposition,
    });
}

fn decide_local_ipv4<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    ipv4: packet::ValidatedIpv4,
    udp_checksum: bool,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    if ipv4.header_len > 20 {
        return Err(Ipv4OptionsUnsupported);
    }
    let flags_fragment =
        packet::read_u16(frame, ipv4.header_offset + 6).ok_or(Ipv4HeaderLengthExceedsPacket)?;
    if ipv4.protocol != 1 {
        return decide_local_transport(frame, ipv4, flags_fragment, udp_checksum);
    }

    if flags_fragment & 0x3fff != 0 {
        return Err(Icmpv4FragmentUnsupported);
    }

    let icmp_offset = ipv4
        .header_offset
        .checked_add(ipv4.header_len)
        .ok_or(Ipv4TotalLengthExceedsPacket)?;
    let icmp_end = ipv4
        .header_offset
        .checked_add(ipv4.total_len)
        .ok_or(Ipv4TotalLengthExceedsPacket)?;
    let icmp = frame
        .get(icmp_offset..icmp_end)
        .ok_or(Ipv4TotalLengthExceedsPacket)?;
    if icmp.len() < 4 {
        return Err(Icmpv4HeaderTruncated);
    }
    if icmp[0] != 8 {
        if crate::internet_checksum(icmp) != 0 {
            return Err(Icmpv4ChecksumInvalid);
        }
        return Ok(PacketDecision::ConsumeIpv4Local);
    }
    if icmp[1] != 0 {
        return Err(Icmpv4EchoCodeInvalid);
    }
    if icmp.len() < 8 {
        return Err(Icmpv4EchoHeaderTruncated);
    }
    if crate::internet_checksum(icmp) != 0 {
        return Err(Icmpv4ChecksumInvalid);
    }

    let interface = snapshot.interface(ingress).ok_or(InterfaceMiss)?;
    if !sender_is_host(snapshot, ingress, ipv4.source)
        || snapshot.is_local_ipv4_on(ingress, ipv4.source)
    {
        return Err(Icmpv4SourceNotUnicast);
    }
    let requester_mac: [u8; 6] = frame
        .get(6..12)
        .ok_or(EthernetHeaderTruncated)?
        .try_into()
        .map_err(|_| EthernetHeaderTruncated)?;
    if requester_mac == [0; 6] || requester_mac[0] & 1 != 0 {
        return Err(Icmpv4EthernetSourceInvalid);
    }
    if frame.get(0..6) != Some(interface.mac.0.as_slice()) {
        return Err(Icmpv4EthernetDestinationNotLocal);
    }
    if !snapshot.ipv4_origin.echo_reply() {
        // RFC 1812 §4.3.3.6 operator option: silently ignore Echo Requests.
        return Err(Icmpv4EchoDisabled);
    }
    let old_icmp_checksum =
        packet::read_u16(frame, icmp_offset + 2).ok_or(Icmpv4HeaderTruncated)?;
    let ipv4_id =
        packet::read_u16(frame, ipv4.header_offset + 4).ok_or(Ipv4HeaderLengthExceedsPacket)?;
    let ipv4_checksum = rfc1624_update(
        ipv4.checksum,
        u16::from_be_bytes([ipv4.ttl, ipv4.protocol]),
        u16::from_be_bytes([snapshot.ipv4_origin.default_ttl(), ipv4.protocol]),
    );
    let ipv4_checksum = rfc1624_update(ipv4_checksum, ipv4_id, 0);
    let ipv4_checksum = rfc1624_update(ipv4_checksum, flags_fragment, 0x4000);
    let icmp_checksum = rfc1624_update(old_icmp_checksum, 0x0800, 0x0000);
    trace.record(TraceEvent::Icmpv4EchoRequestValidated {
        ingress,
        source: ipv4.source,
        destination: ipv4.destination,
    });
    Ok(PacketDecision::Icmpv4EchoReply(Icmpv4EchoReplyDecision {
        egress: ingress,
        local_mac: interface.mac.0,
        requester_mac,
        local_ip: ipv4.destination.octets(),
        requester_ip: ipv4.source.octets(),
        ipv4_checksum,
        icmp_checksum,
        reply_ttl: snapshot.ipv4_origin.default_ttl(),
        icmp_offset,
        icmp_end,
    }))
}

fn decide_arp<T: TraceSink>(
    frame: &[u8],
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    trace: &mut T,
) -> Result<PacketDecision, DropReason> {
    let arp = validate_arp(frame)?;
    match arp.opcode {
        ArpOpcode::Request => trace.record(TraceEvent::ArpRequestValidated {
            ingress,
            sender_protocol: arp.sender_protocol,
            target_protocol: arp.target_protocol,
        }),
        ArpOpcode::Reply => trace.record(TraceEvent::ArpReplyValidated {
            ingress,
            sender_protocol: arp.sender_protocol,
            target_protocol: arp.target_protocol,
        }),
    }
    let sha = arp.sender_hardware.0;
    if sha == [0; 6] {
        return Err(ArpSenderHardwareZero);
    }
    if sha == [0xff; 6] {
        return Err(ArpSenderHardwareBroadcast);
    }
    if sha[0] & 1 != 0 {
        return Err(ArpSenderHardwareMulticast);
    }
    if snapshot.arp_to_control {
        trace.record(TraceEvent::ArpToControl {
            ingress,
            opcode: arp.opcode,
            sender_hardware: arp.sender_hardware,
            sender_protocol: arp.sender_protocol,
            target_protocol: arp.target_protocol,
        });
        return Ok(PacketDecision::ConsumeArp(ControlDisposition::Ignored));
    }
    let target_local = snapshot.is_local_ipv4_on(ingress, arp.target_protocol);
    let sender_local = snapshot.is_local_ipv4_on(ingress, arp.sender_protocol);
    let sender_host = sender_is_host(snapshot, ingress, arp.sender_protocol);
    let static_key = snapshot
        .static_neighbor(ingress, arp.sender_protocol)
        .is_some();
    // ARP-031 (opt-in hardening; RFC 826 places no condition on the
    // sender, so the default learns and answers it): a sender the router
    // could never resolve on this interface (outside every direct route out
    // of it and not one of its gateways) is not a neighbor on this link.
    // When enabled, it is dropped before any state, clock, or reply. A
    // configured static neighbor, our own address (a conflict), and the
    // non-host senders (`sender_is_host` is false for the RFC 5227 probe
    // sender 0.0.0.0 and for connected network or broadcast addresses)
    // keep their dispositions either way.
    if snapshot.arp.require_on_link_sender()
        && !static_key
        && !sender_local
        && sender_host
        && !snapshot.sender_on_link(ingress, arp.sender_protocol)
    {
        return Err(ArpSenderNotOnLink);
    }
    let has_runtime = false;
    let disposition = if static_key {
        ControlDisposition::StaticPreserved
    } else {
        ControlDisposition::Ignored
    };
    if has_runtime {
        trace.record(TraceEvent::ArpControl {
            ingress,
            disposition,
        });
    }
    if arp.opcode == ArpOpcode::Reply || !target_local {
        return Ok(PacketDecision::ConsumeArp(disposition));
    }
    let interface = snapshot.interface(ingress).ok_or(InterfaceMiss)?;
    if frame.get(0..packet::ARP_FRAME_LEN).is_none() {
        return Err(ArpPacketTruncated);
    }
    Ok(PacketDecision::ArpReply(ArpReplyDecision {
        egress: ingress,
        local_mac: interface.mac.0,
        requester_mac: arp.sender_hardware.0,
        requester_protocol: arp.sender_protocol.octets(),
        local_protocol: arp.target_protocol.octets(),
    }))
}

fn sender_is_host(
    snapshot: &ForwardingSnapshot<'_>,
    ingress: IfId,
    sender: crate::Ipv4Address,
) -> bool {
    let octets = sender.octets();
    octets[0] != 0
        && octets[0] != 127
        && octets[0] < 224
        && !snapshot.is_connected_boundary(ingress, sender)
}

/// RFC 6864 §5.3.1 (NAT44-126): an address-sharing device generates the
/// IPv4 ID of the non-atomic datagrams it translates instead of copying it,
/// so the IDs of inside hosts sharing the public address stay unique per
/// (source, destination, protocol) if a datagram is fragmented downstream.
///
/// Runs on the translated frame. A datagram with DF set (atomic, RFC 6864
/// §4.1: its ID has no meaning) keeps its ID, which costs one header read
/// on the fast path; so does any non-NAT decision. A whole DF-clear
/// datagram (the NAT translates no fragment) gets the next ID of its
/// translated tuple from the generator of its protocol: UDP from the UDP
/// runtime, TCP from the TCP runtime, and ICMP (queries and translated
/// errors share protocol 1, so one sequence) from the ICMP query runtime,
/// else the UDP, else the TCP runtime. Each generator counts tuples whose
/// source is the public address (outbound, hairpin) apart from the others
/// (inbound), so outside traffic cannot advance an outbound sequence. The
/// header checksum is updated incrementally (RFC 1624).
///
/// The ID is taken when the core commits the frame for TX, before the
/// backend accepts it: a backend TX rejection does not return it. A plan,
/// MTU, or firewall drop happens earlier and takes none.
fn rewrite_translated_non_atomic_id(
    frame: &mut [u8],
    decision: PacketDecision,
    nat44_udp: &mut Option<&mut Nat44UdpRuntime<'_>>,
    nat44_tcp: &mut Option<&mut Nat44TcpRuntime<'_>>,
    nat44_icmp: &mut Option<&mut Nat44IcmpRuntime<'_>>,
    now_ms: u64,
) -> Result<(), DropReason> {
    if !matches!(
        decision,
        PacketDecision::Nat44Udp(_)
            | PacketDecision::Nat44Tcp(_)
            | PacketDecision::Nat44Icmp(_)
            | PacketDecision::Nat44Icmpv4(_)
    ) {
        return Ok(());
    }
    let header = packet::ETHERNET_HEADER_LEN;
    let flags_fragment = packet::read_u16(frame, header + 6).ok_or(Ipv4HeaderTruncated)?;
    // Atomic (RFC 6864 §4.1: DF set, MF clear, offset 0): the ID is kept.
    // Every other datagram is non-atomic: a whole DF-clear datagram, or a
    // first fragment the association table admitted (NAT-FRAG), whose
    // generated ID the table gives every later fragment of the datagram.
    if flags_fragment & 0x7fff == 0x4000 {
        return Ok(());
    }
    // The NAT translates only IHL=5 datagrams (options are refused before
    // any NAT decision, `Ipv4OptionsUnsupported`), so the IPv4 header is at
    // the fixed offsets after the Ethernet header: ID at 4, flags at 6,
    // protocol at 9, checksum at 10, addresses at 12..20.
    let old_id = packet::read_u16(frame, header + 4).ok_or(Ipv4HeaderTruncated)?;
    let checksum = packet::read_u16(frame, header + 10).ok_or(Ipv4HeaderTruncated)?;
    let addresses: [u8; 8] = frame
        .get(header + 12..header + 20)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Ipv4HeaderTruncated)?;
    let protocol = frame[header + 9];
    let source = [addresses[0], addresses[1], addresses[2], addresses[3]];
    let destination = [addresses[4], addresses[5], addresses[6], addresses[7]];
    let id = match decision {
        PacketDecision::Nat44Udp(_) => nat44_udp
            .as_deref_mut()
            .ok_or(Nat44UdpRuntimeUnavailable)?
            .next_ipv4_id(source, destination, protocol, now_ms),
        PacketDecision::Nat44Tcp(_) => nat44_tcp
            .as_deref_mut()
            .ok_or(Nat44TcpRuntimeUnavailable)?
            .next_ipv4_id(source, destination, protocol, now_ms),
        _ => {
            if let Some(runtime) = nat44_icmp.as_deref_mut() {
                runtime.next_ipv4_id(source, destination, protocol, now_ms)
            } else if let Some(runtime) = nat44_udp.as_deref_mut() {
                runtime.next_ipv4_id(source, destination, protocol, now_ms)
            } else {
                nat44_tcp
                    .as_deref_mut()
                    .ok_or(Nat44IcmpRuntimeUnavailable)?
                    .next_ipv4_id(source, destination, protocol, now_ms)
            }
        }
    }
    .ok_or(Nat44Ipv4IdRateExceeded)?;
    frame[header + 4..header + 6].copy_from_slice(&id.to_be_bytes());
    frame[header + 10..header + 12]
        .copy_from_slice(&rfc1624_update(checksum, old_id, id).to_be_bytes());
    Ok(())
}

fn apply_decision(frame: &mut [u8], decision: PacketDecision) -> Result<(), DropReason> {
    match decision {
        PacketDecision::Ipv4(ipv4) => apply_ipv4_rewrite(frame, ipv4),
        PacketDecision::Nat44Udp(nat) => apply_nat44_udp_rewrite(frame, nat),
        PacketDecision::Nat44Tcp(nat) => apply_nat44_tcp_rewrite(frame, nat),
        PacketDecision::Nat44Icmpv4(nat) => apply_nat44_icmpv4_rewrite(frame, nat),
        PacketDecision::Nat44Icmp(nat) => apply_nat44_icmp_rewrite(frame, nat),
        PacketDecision::ArpReply(arp) => apply_arp_reply(frame, arp),
        PacketDecision::Icmpv4EchoReply(icmp) => apply_icmpv4_echo_reply(frame, icmp),
        PacketDecision::FragmentFollow(follow) => follow.template.apply(frame),
        PacketDecision::ConsumeArp(_)
        | PacketDecision::ConsumeIpv4Local
        | PacketDecision::ConsumeFragmentHeld => {
            unreachable!("consume decisions are never rewritten")
        }
    }
}

fn apply_nat44_icmpv4_rewrite(
    frame: &mut [u8],
    decision: Nat44Icmpv4RewriteDecision,
) -> Result<(), DropReason> {
    let required = [
        (decision.outer_checksum_offset, 2),
        (decision.outer_source_offset, 8),
        (decision.inner_checksum_offset, 2),
        (decision.inner_source_offset, 8),
        (decision.inner_port_offset, 4),
        (decision.icmp_checksum_offset, 2),
    ];
    if frame.get(0..12).is_none()
        || frame.get(decision.outer_ttl_offset).is_none()
        || required
            .iter()
            .any(|(offset, len)| frame.get(*offset..*offset + *len).is_none())
        || decision
            .transport_checksum_offset
            .is_some_and(|offset| frame.get(offset..offset + 2).is_none())
    {
        return Err(Nat44Icmpv4QuoteTruncated);
    }
    frame[0..6].copy_from_slice(&decision.destination_mac);
    frame[6..12].copy_from_slice(&decision.source_mac);
    frame[decision.outer_ttl_offset] = decision.outer_ttl;
    frame[decision.outer_checksum_offset..decision.outer_checksum_offset + 2]
        .copy_from_slice(&decision.outer_checksum.to_be_bytes());
    let outer = decision.outer_source_offset;
    frame[outer..outer + 4].copy_from_slice(&decision.outer_source);
    frame[outer + 4..outer + 8].copy_from_slice(&decision.outer_destination);
    frame[decision.inner_checksum_offset..decision.inner_checksum_offset + 2]
        .copy_from_slice(&decision.inner_checksum.to_be_bytes());
    let inner = decision.inner_source_offset;
    frame[inner..inner + 4].copy_from_slice(&decision.inner_source);
    frame[inner + 4..inner + 8].copy_from_slice(&decision.inner_destination);
    let ports = decision.inner_port_offset;
    frame[ports..ports + 2].copy_from_slice(&decision.inner_source_port.to_be_bytes());
    if !decision.inner_identifier_only {
        frame[ports + 2..ports + 4].copy_from_slice(&decision.inner_destination_port.to_be_bytes());
    }
    if let (Some(offset), Some(checksum)) = (
        decision.transport_checksum_offset,
        decision.transport_checksum,
    ) {
        frame[offset..offset + 2].copy_from_slice(&checksum.to_be_bytes());
    }
    frame[decision.icmp_checksum_offset..decision.icmp_checksum_offset + 2]
        .copy_from_slice(&decision.icmp_checksum.to_be_bytes());
    Ok(())
}

fn apply_nat44_tcp_rewrite(
    frame: &mut [u8],
    decision: Nat44TcpRewriteDecision,
) -> Result<(), DropReason> {
    if frame.get(0..12).is_none()
        || frame.get(decision.forwarding.ttl_offset).is_none()
        || frame
            .get(decision.forwarding.checksum_offset..decision.forwarding.checksum_end)
            .is_none()
        || frame
            .get(decision.address_offset..decision.address_end)
            .is_none()
        || frame.get(decision.port_offset..decision.port_end).is_none()
        || frame
            .get(decision.tcp_checksum_offset..decision.tcp_checksum_end)
            .is_none()
        || decision
            .hairpin_destination
            .is_some_and(|rewrite| !rewrite.fits(frame))
    {
        return Err(Nat44TcpHeaderTruncated);
    }
    frame[0..6].copy_from_slice(&decision.forwarding.destination_mac);
    frame[6..12].copy_from_slice(&decision.forwarding.source_mac);
    frame[decision.forwarding.ttl_offset] = decision.forwarding.new_ttl_protocol.to_be_bytes()[0];
    frame[decision.forwarding.checksum_offset..decision.forwarding.checksum_end]
        .copy_from_slice(&decision.ipv4_checksum.to_be_bytes());
    frame[decision.address_offset..decision.address_end].copy_from_slice(&decision.new_address);
    frame[decision.port_offset..decision.port_end]
        .copy_from_slice(&decision.new_port.to_be_bytes());
    if let Some(rewrite) = decision.hairpin_destination {
        rewrite.apply(frame);
    }
    frame[decision.tcp_checksum_offset..decision.tcp_checksum_end]
        .copy_from_slice(&decision.tcp_checksum.to_be_bytes());
    Ok(())
}

fn apply_nat44_udp_rewrite(
    frame: &mut [u8],
    decision: Nat44UdpRewriteDecision,
) -> Result<(), DropReason> {
    if frame.get(0..12).is_none()
        || frame.get(decision.forwarding.ttl_offset).is_none()
        || frame
            .get(decision.forwarding.checksum_offset..decision.forwarding.checksum_end)
            .is_none()
        || frame
            .get(decision.address_offset..decision.address_end)
            .is_none()
        || frame.get(decision.port_offset..decision.port_end).is_none()
        || frame
            .get(decision.udp_checksum_offset..decision.udp_checksum_end)
            .is_none()
        || decision
            .hairpin_destination
            .is_some_and(|rewrite| !rewrite.fits(frame))
    {
        return Err(Nat44UdpHeaderTruncated);
    }
    frame[0..6].copy_from_slice(&decision.forwarding.destination_mac);
    frame[6..12].copy_from_slice(&decision.forwarding.source_mac);
    frame[decision.forwarding.ttl_offset] = decision.forwarding.new_ttl_protocol.to_be_bytes()[0];
    frame[decision.forwarding.checksum_offset..decision.forwarding.checksum_end]
        .copy_from_slice(&decision.ipv4_checksum.to_be_bytes());
    frame[decision.address_offset..decision.address_end].copy_from_slice(&decision.new_address);
    frame[decision.port_offset..decision.port_end]
        .copy_from_slice(&decision.new_port.to_be_bytes());
    if let Some(rewrite) = decision.hairpin_destination {
        rewrite.apply(frame);
    }
    frame[decision.udp_checksum_offset..decision.udp_checksum_end]
        .copy_from_slice(&decision.udp_checksum.to_be_bytes());
    Ok(())
}

fn apply_ipv4_rewrite(frame: &mut [u8], decision: Ipv4RewriteDecision) -> Result<(), DropReason> {
    if frame.get(0..6).is_none()
        || frame.get(6..12).is_none()
        || frame.get(decision.ttl_offset).is_none()
        || frame
            .get(decision.checksum_offset..decision.checksum_end)
            .is_none()
    {
        return Err(Ipv4HeaderLengthExceedsPacket);
    }
    frame[0..6].copy_from_slice(&decision.destination_mac);
    frame[6..12].copy_from_slice(&decision.source_mac);
    frame[decision.ttl_offset] = decision.new_ttl_protocol.to_be_bytes()[0];
    let checksum = rfc1624_update(
        decision.old_checksum,
        decision.old_ttl_protocol,
        decision.new_ttl_protocol,
    );
    frame[decision.checksum_offset..decision.checksum_end].copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

fn apply_arp_reply(frame: &mut [u8], decision: ArpReplyDecision) -> Result<(), DropReason> {
    if frame.get(0..packet::ARP_FRAME_LEN).is_none() {
        return Err(ArpPacketTruncated);
    }
    frame[0..6].copy_from_slice(&decision.requester_mac);
    frame[6..12].copy_from_slice(&decision.local_mac);
    frame[20..22].copy_from_slice(&2_u16.to_be_bytes());
    frame[22..28].copy_from_slice(&decision.local_mac);
    frame[28..32].copy_from_slice(&decision.local_protocol);
    frame[32..38].copy_from_slice(&decision.requester_mac);
    frame[38..42].copy_from_slice(&decision.requester_protocol);
    Ok(())
}

fn apply_icmpv4_echo_reply(
    frame: &mut [u8],
    decision: Icmpv4EchoReplyDecision,
) -> Result<(), DropReason> {
    if frame.get(0..12).is_none()
        || frame.get(14..34).is_none()
        || frame.get(decision.icmp_offset..decision.icmp_end).is_none()
        || frame
            .get(decision.icmp_offset..decision.icmp_offset + 4)
            .is_none()
    {
        return Err(Ipv4TotalLengthExceedsPacket);
    }

    frame[0..6].copy_from_slice(&decision.requester_mac);
    frame[6..12].copy_from_slice(&decision.local_mac);
    frame[18..20].copy_from_slice(&0_u16.to_be_bytes());
    frame[20..22].copy_from_slice(&0x4000_u16.to_be_bytes());
    frame[22] = decision.reply_ttl;
    frame[24..26].copy_from_slice(&decision.ipv4_checksum.to_be_bytes());
    frame[26..30].copy_from_slice(&decision.local_ip);
    frame[30..34].copy_from_slice(&decision.requester_ip);
    frame[decision.icmp_offset] = 0;
    frame[decision.icmp_offset + 2..decision.icmp_offset + 4]
        .copy_from_slice(&decision.icmp_checksum.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        decide_ipv4, forward_batch, next_publication_nonce_from, ArpPolicy, BatchReport,
        DropReason, Ipv4OriginPolicy, ValidatedForwardingOwner, FULL_FORWARDING_VALIDATIONS,
        VALIDATED_OWNER_AUTHORITY_BIT,
    };
    use crate::{
        internet_checksum, ipv4_header_checksum, BatchCompletion, DirectoryBucket, DirectoryNode,
        FirewallAction, FirewallConfig, FirewallHashKey, FirewallInterface, FirewallIpv4Prefix,
        FirewallPolicy, FirewallPortRange, FirewallProtocol, FirewallRule, FirewallRuleId,
        FirewallRuntime, FirewallStateSlot, ForwardingSnapshot, IfId, Interface, Ipv4Address,
        LocalIpv4Binding, MacAddress, MonotonicMillis, Nat44Icmpv4ErrorPolicy, Nat44TcpConfig,
        Nat44TcpHashKey, Nat44TcpIndexStorage, Nat44TcpMappingSlot, Nat44TcpPolicy,
        Nat44TcpRuntime, Nat44TcpSessionSlot, Nat44UdpConfig, Nat44UdpMappingSlot,
        Nat44UdpPeerSlot, Nat44UdpPolicy, NoTrace, PacketBatch, PacketLease, PacketSlot,
        PortOwnerSlot, Route, SlotCompletion, TraceEvent, TraceSink,
    };
    use std::{
        cell::Cell,
        panic::{catch_unwind, AssertUnwindSafe},
    };

    const LAN: IfId = IfId(1);
    const WAN: IfId = IfId(2);
    const PUBLIC: Ipv4Address = Ipv4Address::from_octets([203, 0, 113, 10]);
    const INTERNAL: Ipv4Address = Ipv4Address::from_octets([10, 0, 0, 10]);
    const REMOTE: Ipv4Address = Ipv4Address::from_octets([198, 51, 100, 20]);
    const ROUTER: Ipv4Address = Ipv4Address::from_octets([198, 51, 100, 1]);

    fn empty_validated_owner() -> ValidatedForwardingOwner {
        ValidatedForwardingOwner::new(
            Vec::new().into_boxed_slice(),
            Vec::new().into_boxed_slice(),
            Vec::new().into_boxed_slice(),
            Vec::new().into_boxed_slice(),
            Ipv4OriginPolicy::default(),
        )
        .unwrap()
    }

    fn report(
        core: (usize, usize, usize, usize),
        backend: (usize, usize, usize, usize),
    ) -> BatchReport<()> {
        let (received, tx_requested, dropped, consumed) = core;
        let (completion_tx_requested, tx_accepted, tx_rejected, recycled) = backend;
        BatchReport {
            received,
            tx_requested,
            dropped,
            consumed,
            completion: BatchCompletion {
                tx_requested: completion_tx_requested,
                tx_accepted,
                tx_rejected,
                recycled,
                error: None,
            },
        }
    }

    #[test]
    fn validated_owner_snapshot_is_o1_lifetime_bound_and_move_stable() {
        FULL_FORWARDING_VALIDATIONS.with(|count| count.set(0));
        let owner = empty_validated_owner();
        assert_eq!(FULL_FORWARDING_VALIDATIONS.with(std::cell::Cell::get), 1);
        let first = owner.snapshot();
        let identity = first.identity();
        let publication_nonce = first.publication_nonce();
        for _ in 0..1_024 {
            let snapshot = owner.snapshot();
            assert_eq!(snapshot.identity(), identity);
            assert_eq!(snapshot.publication_nonce(), publication_nonce);
        }
        assert_eq!(FULL_FORWARDING_VALIDATIONS.with(std::cell::Cell::get), 1);

        let moved = owner;
        let moved_snapshot = moved.snapshot();
        assert_eq!(moved_snapshot.identity(), identity);
        assert_eq!(moved_snapshot.publication_nonce(), publication_nonce);
    }

    /// The ARP policy is RFC 826 by default; opting into ARP-031 changes
    /// the authority of a borrowed snapshot (mixed only when non-default,
    /// so existing authorities are unchanged) and keeps the nonce of an
    /// owner snapshot.
    #[test]
    fn arp_policy_defaults_to_rfc826_and_is_part_of_borrowed_authority() {
        let required = ArpPolicy::RFC826.with_require_on_link_sender(true);
        assert_eq!(ArpPolicy::default(), ArpPolicy::RFC826);
        assert!(!ArpPolicy::RFC826.require_on_link_sender());
        assert!(required.require_on_link_sender());
        let borrowed = ForwardingSnapshot::new(&[], &[], &[], &[]).unwrap();
        assert_eq!(borrowed.arp_policy(), ArpPolicy::RFC826);
        let hardened = borrowed.with_arp_policy(required);
        assert_eq!(hardened.arp_policy(), required);
        assert_ne!(hardened.authority(), borrowed.authority());
        assert_eq!(hardened.publication_nonce(), 0);
        assert_eq!(
            hardened.with_arp_policy(ArpPolicy::RFC826).authority(),
            borrowed.authority()
        );
        let owner = empty_validated_owner();
        assert_eq!(owner.snapshot().arp_policy(), ArpPolicy::RFC826);
        let nonce = owner.snapshot().publication_nonce();
        let owner = owner.with_arp_policy(required);
        assert_eq!(owner.snapshot().arp_policy(), required);
        assert_eq!(owner.snapshot().publication_nonce(), nonce);
        assert_eq!(
            owner
                .snapshot()
                .with_arp_policy(ArpPolicy::RFC826)
                .authority(),
            nonce
        );
    }

    #[test]
    fn validated_owner_nonce_distinguishes_equal_empty_storage_without_identity_leak() {
        let first = empty_validated_owner();
        let second = empty_validated_owner();
        let first_snapshot = first.snapshot();
        let second_snapshot = second.snapshot();
        assert!(first_snapshot.routes.as_ptr() == second_snapshot.routes.as_ptr());
        assert!(first_snapshot.interfaces.as_ptr() == second_snapshot.interfaces.as_ptr());
        assert!(first_snapshot.neighbors.as_ptr() == second_snapshot.neighbors.as_ptr());
        assert!(first_snapshot.local_ipv4.as_ptr() == second_snapshot.local_ipv4.as_ptr());
        assert_eq!(first_snapshot.identity(), second_snapshot.identity());
        assert_ne!(
            first_snapshot.publication_nonce(),
            second_snapshot.publication_nonce()
        );
        assert_ne!(
            first_snapshot.publication_nonce() & VALIDATED_OWNER_AUTHORITY_BIT,
            0
        );
        assert_eq!(
            format!("{first_snapshot:?}"),
            "ForwardingSnapshot { routes_len: 0, interfaces_len: 0, neighbors_len: 0, \
             local_ipv4_len: 0, ipv4_origin: Ipv4OriginPolicy { default_ttl: 64, echo_reply: true }, \
             arp: ArpPolicy { require_on_link_sender: false }, \
             source_validation_len: 0, input_firewall_rules_len: 0, \
             input_firewall_default: Accept, .. }"
        );
        assert_eq!(
            format!("{first:?}"),
            "ValidatedForwardingOwner { routes_len: 0, interfaces_len: 0, neighbors_len: 0, \
             local_ipv4_len: 0, ipv4_origin: Ipv4OriginPolicy { default_ttl: 64, echo_reply: true }, \
             arp: ArpPolicy { require_on_link_sender: false }, \
             source_validation_len: 0, input_firewall_rules_len: 0, \
             input_firewall_default: Accept, .. }"
        );
    }

    #[test]
    fn publication_nonce_is_monotonic_and_never_wraps() {
        use std::sync::atomic::AtomicU64;

        let counter = AtomicU64::new(1);
        assert_eq!(next_publication_nonce_from(&counter), Some(1));
        assert_eq!(next_publication_nonce_from(&counter), Some(2));

        let counter = AtomicU64::new(u64::MAX - 1);
        assert_eq!(next_publication_nonce_from(&counter), Some(u64::MAX - 1));
        assert_eq!(next_publication_nonce_from(&counter), Some(u64::MAX));
        assert_eq!(next_publication_nonce_from(&counter), None);
        assert_eq!(next_publication_nonce_from(&counter), None);
    }

    #[test]
    fn legacy_snapshot_identity_keeps_all_pointer_and_length_facts() {
        let interfaces = [Interface {
            id: LAN,
            mac: MacAddress([2, 0, 0, 0, 0, 1]),
            mtu: 1500,
        }];
        let neighbors = [crate::Neighbor {
            interface: LAN,
            target: Ipv4Address::from_octets([10, 0, 0, 2]),
            mac: MacAddress([2, 0, 0, 0, 0, 2]),
        }];
        let bindings = [LocalIpv4Binding {
            interface: LAN,
            address: Ipv4Address::from_octets([10, 0, 0, 1]),
        }];
        let empty =
            ForwardingSnapshot::new(&[], &interfaces, &neighbors[..0], &bindings[..0]).unwrap();
        let populated = ForwardingSnapshot::new(&[], &interfaces, &neighbors, &bindings).unwrap();
        assert!(empty.neighbors.as_ptr() == populated.neighbors.as_ptr());
        assert!(empty.local_ipv4.as_ptr() == populated.local_ipv4.as_ptr());
        assert_ne!(empty.identity(), populated.identity());
        assert_eq!(empty.publication_nonce(), 0);
        assert_eq!(populated.publication_nonce(), 0);
    }

    #[test]
    fn batch_report_invariants_cover_core_and_backend_accounting() {
        assert!(report((5, 2, 2, 1), (2, 1, 1, 3)).invariants_hold());
        assert!(!report((6, 2, 2, 1), (2, 1, 1, 3)).invariants_hold());
        assert!(!report((5, 2, 2, 1), (1, 1, 0, 3)).invariants_hold());
        assert!(!report((5, 2, 2, 1), (2, 2, 1, 3)).invariants_hold());
        assert!(!report((5, 2, 2, 1), (2, 1, 1, 2)).invariants_hold());
    }

    #[test]
    fn batch_report_invariants_reject_counter_overflow() {
        assert!(!report(
            (usize::MAX, usize::MAX, 1, 0),
            (usize::MAX, usize::MAX, 0, 1),
        )
        .invariants_hold());
    }

    struct NeverLeasedSlot;

    impl PacketSlot for NeverLeasedSlot {
        fn ingress(&self) -> IfId {
            unreachable!("accounting-only batch never leases a slot")
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            unreachable!("accounting-only batch never leases a slot")
        }

        fn complete(self, _completion: SlotCompletion) {
            unreachable!("accounting-only batch never leases a slot")
        }
    }

    struct AccountingOnlyBatch {
        completion: BatchCompletion<()>,
    }

    impl PacketBatch for AccountingOnlyBatch {
        type Error = ();
        type Slot<'a> = NeverLeasedSlot;

        fn next_packet(&mut self) -> Option<PacketLease<Self::Slot<'_>>> {
            None
        }

        fn finish(self) -> BatchCompletion<Self::Error> {
            self.completion
        }
    }

    struct OnePacketSlot<'a> {
        ingress: IfId,
        frame: &'a mut [u8],
        completion: &'a Cell<Option<SlotCompletion>>,
    }

    impl PacketSlot for OnePacketSlot<'_> {
        fn ingress(&self) -> IfId {
            self.ingress
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            self.frame
        }

        fn complete(self, completion: SlotCompletion) {
            assert_eq!(self.completion.replace(Some(completion)), None);
        }
    }

    struct OnePacketBatch<'a> {
        ingress: IfId,
        frame: Option<&'a mut [u8]>,
        completion: &'a Cell<Option<SlotCompletion>>,
    }

    impl PacketBatch for OnePacketBatch<'_> {
        type Error = ();
        type Slot<'a>
            = OnePacketSlot<'a>
        where
            Self: 'a;

        fn next_packet(&mut self) -> Option<PacketLease<Self::Slot<'_>>> {
            self.frame.take().map(|frame| {
                PacketLease::new(OnePacketSlot {
                    ingress: self.ingress,
                    frame,
                    completion: self.completion,
                })
            })
        }

        fn finish(self) -> BatchCompletion<Self::Error> {
            let completion = self
                .completion
                .get()
                .expect("one packet must complete exactly once");
            match completion {
                SlotCompletion::Transmit(_) => BatchCompletion {
                    tx_requested: 1,
                    tx_accepted: 1,
                    tx_rejected: 0,
                    recycled: 0,
                    error: None,
                },
                SlotCompletion::Recycle(_)
                | SlotCompletion::Consume(_)
                | SlotCompletion::LeaseAbandoned => BatchCompletion {
                    tx_requested: 0,
                    tx_accepted: 0,
                    tx_rejected: 0,
                    recycled: 1,
                    error: None,
                },
            }
        }
    }

    #[derive(Default)]
    struct RecordingTrace {
        events: Vec<TraceEvent>,
    }

    impl TraceSink for RecordingTrace {
        fn record(&mut self, event: TraceEvent) {
            self.events.push(event);
        }
    }

    fn assert_invalid_batch_has_no_terminal_trace(completion: BatchCompletion<()>) {
        let snapshot = ForwardingSnapshot::new(&[], &[], &[], &[]).unwrap();
        let mut trace = RecordingTrace::default();
        let result = catch_unwind(AssertUnwindSafe(|| {
            forward_batch(AccountingOnlyBatch { completion }, &snapshot, &mut trace)
        }));
        if cfg!(debug_assertions) {
            assert!(result.is_err(), "debug builds reject invalid accounting");
        } else {
            assert!(result.is_ok(), "release builds return the invalid report");
        }
        assert!(
            !trace
                .events
                .iter()
                .any(|event| matches!(event, TraceEvent::BatchCompleted { .. })),
            "invalid accounting must not publish a terminal batch trace"
        );
    }

    #[test]
    fn preaccounted_batch_violates_fresh_batch_precondition_before_terminal_trace() {
        assert_invalid_batch_has_no_terminal_trace(BatchCompletion {
            tx_requested: 1,
            tx_accepted: 1,
            tx_rejected: 0,
            recycled: 0,
            error: None,
        });
    }

    #[test]
    fn malformed_backend_completion_is_rejected_before_terminal_trace() {
        assert_invalid_batch_has_no_terminal_trace(BatchCompletion {
            tx_requested: 0,
            tx_accepted: 1,
            tx_rejected: 0,
            recycled: 0,
            error: Some(()),
        });
    }

    fn tcp_syn_frame() -> Vec<u8> {
        let mut frame = vec![0_u8; 60];
        frame[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 10]);
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&40_u16.to_be_bytes());
        frame[20..22].copy_from_slice(&0x4000_u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = 6;
        frame[26..30].copy_from_slice(&INTERNAL.octets());
        frame[30..34].copy_from_slice(&REMOTE.octets());
        frame[34..36].copy_from_slice(&12_345_u16.to_be_bytes());
        frame[36..38].copy_from_slice(&443_u16.to_be_bytes());
        frame[38..42].copy_from_slice(&1_u32.to_be_bytes());
        frame[46] = 5 << 4;
        frame[47] = 0x02;
        frame[48..50].copy_from_slice(&4096_u16.to_be_bytes());
        let mut pseudo = Vec::with_capacity(32);
        pseudo.extend_from_slice(&INTERNAL.octets());
        pseudo.extend_from_slice(&REMOTE.octets());
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&20_u16.to_be_bytes());
        pseudo.extend_from_slice(&frame[34..54]);
        let tcp_checksum = internet_checksum(&pseudo);
        frame[50..52].copy_from_slice(&tcp_checksum.to_be_bytes());
        let ipv4_checksum = ipv4_header_checksum(&frame[14..34]);
        frame[24..26].copy_from_slice(&ipv4_checksum.to_be_bytes());
        frame
    }

    #[test]
    fn exhausted_tcp_revision_in_firewall_composition_is_typed_and_byte_atomic() {
        let routes = [
            Route::new(Ipv4Address::from_octets([10, 0, 0, 0]), 24, LAN, None).unwrap(),
            Route::new(
                Ipv4Address::from_octets([0; 4]),
                0,
                WAN,
                Some(Ipv4Address::from_octets([203, 0, 113, 1])),
            )
            .unwrap(),
        ];
        let interfaces = [
            Interface {
                id: LAN,
                mac: MacAddress([2, 0, 0, 0, 0, 1]),
                mtu: 1500,
            },
            Interface {
                id: WAN,
                mac: MacAddress([2, 0, 0, 0, 0, 2]),
                mtu: 1500,
            },
        ];
        let neighbors = [
            crate::Neighbor {
                interface: LAN,
                target: INTERNAL,
                mac: MacAddress([2, 0, 0, 0, 0, 10]),
            },
            crate::Neighbor {
                interface: WAN,
                target: Ipv4Address::from_octets([203, 0, 113, 1]),
                mac: MacAddress([2, 0, 0, 0, 0, 20]),
            },
        ];
        let bindings = [
            LocalIpv4Binding {
                interface: LAN,
                address: Ipv4Address::from_octets([10, 0, 0, 1]),
            },
            LocalIpv4Binding {
                interface: WAN,
                address: PUBLIC,
            },
        ];
        let snapshot =
            ForwardingSnapshot::new(&routes, &interfaces, &neighbors, &bindings).unwrap();
        let udp_config = Nat44UdpConfig::new(
            &snapshot,
            LAN,
            WAN,
            PUBLIC,
            40_000,
            40_000,
            Nat44UdpPolicy::default(),
        )
        .unwrap();
        let tcp_config = Nat44TcpConfig::new(
            &snapshot,
            LAN,
            WAN,
            PUBLIC,
            40_000,
            40_000,
            Nat44TcpPolicy::default(),
        )
        .unwrap();
        let rules = [FirewallRule::new(
            FirewallRuleId(1),
            FirewallInterface::Interface(LAN),
            FirewallInterface::Interface(WAN),
            FirewallIpv4Prefix::new(Ipv4Address::from_octets([10, 0, 0, 0]), 24)
                .unwrap()
                .into(),
            FirewallIpv4Prefix::new(Ipv4Address::from_octets([0; 4]), 0)
                .unwrap()
                .into(),
            FirewallProtocol::Tcp,
            FirewallPortRange::new(1, u16::MAX).unwrap(),
            FirewallPortRange::new(1, u16::MAX).unwrap(),
            FirewallAction::AllowStateful,
        )];
        let firewall_config = FirewallConfig::new(
            &snapshot,
            &rules,
            FirewallPolicy::default(),
            1,
            FirewallHashKey::new(0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210).unwrap(),
        )
        .unwrap();

        let mut mappings = [Nat44TcpMappingSlot::default(); 1];
        let mut sessions = [Nat44TcpSessionSlot::default(); 1];
        let mut mapping_buckets = [DirectoryBucket::default(); 1];
        let mut mapping_nodes = [DirectoryNode::default(); 1];
        let mut session_buckets = [DirectoryBucket::default(); 1];
        let mut session_nodes = [DirectoryNode::default(); 1];
        let mut session_address_buckets = session_buckets;
        let mut session_address_nodes = session_nodes;
        let mut owners = [PortOwnerSlot::default(); 1];
        let mut owner_bits = vec![0_u64; crate::port_free_bitmap_words(1)];
        let mut firewall_states = [FirewallStateSlot::default(); 1];
        let before_mappings = mappings;
        let before_sessions = sessions;
        let before_mapping_buckets = mapping_buckets;
        let before_mapping_nodes = mapping_nodes;
        let before_session_buckets = session_buckets;
        let before_session_nodes = session_nodes;
        let before_owners = owners;
        let before_firewall_states = firewall_states;
        let mut frame = tcp_syn_frame();
        let original = frame.clone();
        let completion = Cell::new(None);

        {
            let mut tcp = Nat44TcpRuntime::new(
                tcp_config,
                &mut mappings,
                &mut sessions,
                Nat44TcpIndexStorage::new(
                    &mut mapping_buckets,
                    &mut mapping_nodes,
                    &mut session_buckets,
                    &mut session_nodes,
                    &mut session_address_buckets,
                    &mut session_address_nodes,
                    &mut owners,
                    &mut owner_bits,
                    crate::nat44_host_quota::leaked_host_storage(1),
                ),
                Nat44TcpHashKey::new(0xc001_d00d_f00d_beef, 0x1234_5678_9abc_def0).unwrap(),
            )
            .unwrap();
            tcp.exhaust_state_revision_at_for_test(0);
            let before_tcp_counters = tcp.counters();
            let mut firewall = FirewallRuntime::new(firewall_config, &mut firewall_states);
            let before_firewall_counters = firewall.counters();
            let mut control = crate::ControlQueue::new(4);
            let report = crate::forward_batch_with_control(
                OnePacketBatch {
                    ingress: LAN,
                    frame: Some(&mut frame),
                    completion: &completion,
                },
                &snapshot.with_now(MonotonicMillis(0)),
                &mut control,
                crate::Services {
                    nat44_udp: (None).map(|runtime| (&udp_config, runtime)),
                    nat44_tcp: (Some(&mut tcp)).map(|runtime| (&tcp_config, runtime)),
                    firewall: (Some(&mut firewall)).map(|runtime| (&firewall_config, runtime)),
                    ..crate::Services::default()
                },
                &mut NoTrace,
            );
            assert_eq!(
                (report.received, report.tx_requested, report.dropped),
                (1, 0, 1)
            );
            assert_eq!(report.completion.recycled, 1);
            let mut expected_tcp_counters = before_tcp_counters;
            expected_tcp_counters.config_mismatches += 1;
            assert_eq!(tcp.counters(), expected_tcp_counters);
            assert_eq!(tcp.mappings(), &before_mappings);
            assert_eq!(tcp.sessions(), &before_sessions);
            let mut expected_firewall_counters = before_firewall_counters;
            expected_firewall_counters.state_probes += 1;
            expected_firewall_counters.rule_evaluations += 1;
            assert_eq!(firewall.counters(), expected_firewall_counters);
            assert_eq!(firewall.states(), &before_firewall_states);
        }

        assert_eq!(
            completion.get(),
            Some(SlotCompletion::Recycle(DropReason::Nat44TcpConfigMismatch))
        );
        assert_eq!(frame, original);
        assert_eq!(mappings, before_mappings);
        assert_eq!(sessions, before_sessions);
        assert_eq!(mapping_buckets, before_mapping_buckets);
        assert_eq!(mapping_nodes, before_mapping_nodes);
        assert_eq!(session_buckets, before_session_buckets);
        assert_eq!(session_nodes, before_session_nodes);
        assert_eq!(owners, before_owners);
        assert_eq!(firewall_states, before_firewall_states);
    }

    fn frag_needed_frame() -> Vec<u8> {
        let mut frame = vec![0_u8; 14 + 20 + 8 + 20 + 8];
        frame[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 3]);
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&56_u16.to_be_bytes());
        frame[20..22].copy_from_slice(&0x4000_u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = 1;
        frame[26..30].copy_from_slice(&ROUTER.octets());
        frame[30..34].copy_from_slice(&PUBLIC.octets());
        frame[34..36].copy_from_slice(&[3, 4]);
        frame[40..42].copy_from_slice(&1500_u16.to_be_bytes());
        frame[42] = 0x45;
        frame[44..46].copy_from_slice(&28_u16.to_be_bytes());
        frame[48..50].copy_from_slice(&0x4000_u16.to_be_bytes());
        frame[50] = 64;
        frame[51] = 17;
        frame[54..58].copy_from_slice(&PUBLIC.octets());
        frame[58..62].copy_from_slice(&REMOTE.octets());
        frame[62..64].copy_from_slice(&40_000_u16.to_be_bytes());
        frame[64..66].copy_from_slice(&53_u16.to_be_bytes());
        frame[66..68].copy_from_slice(&8_u16.to_be_bytes());
        let inner_checksum = ipv4_header_checksum(&frame[42..62]);
        frame[52..54].copy_from_slice(&inner_checksum.to_be_bytes());
        let icmp_checksum = crate::internet_checksum(&frame[34..70]);
        frame[36..38].copy_from_slice(&icmp_checksum.to_be_bytes());
        let outer_checksum = ipv4_header_checksum(&frame[14..34]);
        frame[24..26].copy_from_slice(&outer_checksum.to_be_bytes());
        frame
    }

    fn assert_icmp_routing_defense(routes: &[Route], expected: DropReason) {
        let interfaces = [
            Interface {
                id: LAN,
                mac: MacAddress([2, 0, 0, 0, 0, 1]),
                mtu: 1500,
            },
            Interface {
                id: WAN,
                mac: MacAddress([2, 0, 0, 0, 0, 2]),
                mtu: 1500,
            },
        ];
        let bindings = [
            LocalIpv4Binding {
                interface: LAN,
                address: Ipv4Address::from_octets([10, 0, 0, 1]),
            },
            LocalIpv4Binding {
                interface: WAN,
                address: PUBLIC,
            },
        ];
        let snapshot = ForwardingSnapshot::new(routes, &interfaces, &[], &bindings).unwrap();
        let config = Nat44UdpConfig::new(
            &snapshot,
            LAN,
            WAN,
            PUBLIC,
            40_000,
            40_000,
            Nat44UdpPolicy::default().with_icmpv4_errors(Nat44Icmpv4ErrorPolicy::ExternalOnly),
        )
        .unwrap();
        let mut mappings = [Nat44UdpMappingSlot::default(); 1];
        let mut peers = [Nat44UdpPeerSlot::default(); 1];
        let mut nat_indexes =
            crate::nat44::TestNat44UdpIndexes::new(config, mappings.len(), peers.len());
        let mut nat = nat_indexes.runtime(config, &mut mappings, &mut peers);
        let plan = nat.plan_outbound(INTERNAL, 12_345, REMOTE, 53, 0).unwrap();
        nat.commit_outbound(plan, 0).unwrap();
        let before_mapping = nat.mappings()[0];
        let before_peer = nat.peers()[0];
        let before_counters = nat.counters();
        let mut generated_errors = None;
        let mut udp = Some(&mut nat);
        let mut tcp = None;
        let mut firewall = None;
        let mut firewall_audit = None;
        let mut firewall_plan = None;
        let result = decide_ipv4(
            &frag_needed_frame(),
            &snapshot,
            WAN,
            false,
            &mut generated_errors,
            Some(&config),
            &mut udp,
            None,
            &mut tcp,
            None,
            &mut None,
            None,
            &mut firewall,
            &mut firewall_audit,
            &mut firewall_plan,
            &mut NoTrace,
        );
        assert!(matches!(result, Err(reason) if reason == expected));
        assert_eq!(nat.mappings()[0], before_mapping);
        assert_eq!(nat.peers()[0], before_peer);
        assert_eq!(nat.counters(), before_counters);
    }

    #[test]
    fn icmp_translation_route_miss_and_wrong_egress_are_defensive_and_read_only() {
        let route_to_router = Route::new(ROUTER, 32, WAN, None).expect("host route is canonical");
        assert_icmp_routing_defense(&[route_to_router], DropReason::RouteMiss);
        let default = Route::new(Ipv4Address::from_octets([0; 4]), 0, WAN, None).unwrap();
        assert_icmp_routing_defense(&[default], DropReason::Nat44Icmpv4WrongEgress);
    }

    #[test]
    fn drop_reason_discriminants_and_codes_are_stable_and_unique() {
        let expected = [
            (1, "ETHERNET_HEADER_TRUNCATED"),
            (2, "UNSUPPORTED_ETHERTYPE"),
            (3, "IPV4_HEADER_TRUNCATED"),
            (4, "IPV4_VERSION_UNSUPPORTED"),
            (5, "IPV4_IHL_TOO_SMALL"),
            (6, "IPV4_HEADER_LENGTH_EXCEEDS_PACKET"),
            (7, "IPV4_TOTAL_LENGTH_TOO_SMALL"),
            (8, "IPV4_TOTAL_LENGTH_EXCEEDS_PACKET"),
            (9, "IPV4_HEADER_CHECKSUM_INVALID"),
            (10, "IPV4_OPTIONS_UNSUPPORTED"),
            (11, "IPV4_TTL_EXPIRED"),
            (12, "ROUTE_MISS"),
            (13, "NEIGHBOR_UNRESOLVED"),
            (14, "INTERFACE_MISS"),
            (15, "ARP_PACKET_TRUNCATED"),
            (16, "ARP_HARDWARE_TYPE_UNSUPPORTED"),
            (17, "ARP_PROTOCOL_TYPE_UNSUPPORTED"),
            (18, "ARP_HARDWARE_LENGTH_UNSUPPORTED"),
            (19, "ARP_PROTOCOL_LENGTH_UNSUPPORTED"),
            (20, "ARP_REPLY_UNSUPPORTED"),
            (21, "ARP_OPCODE_UNSUPPORTED"),
            (22, "ARP_TARGET_NOT_LOCAL"),
            (23, "ARP_SENDER_HARDWARE_ZERO"),
            (24, "ARP_SENDER_HARDWARE_BROADCAST"),
            (25, "ARP_SENDER_HARDWARE_MULTICAST"),
            (26, "ICMPV4_HEADER_TRUNCATED"),
            (27, "ICMPV4_ECHO_HEADER_TRUNCATED"),
            (28, "ICMPV4_CHECKSUM_INVALID"),
            (29, "ICMPV4_ECHO_CODE_INVALID"),
            (30, "ICMPV4_FRAGMENT_UNSUPPORTED"),
            (31, "ICMPV4_SOURCE_NOT_UNICAST"),
            (32, "ICMPV4_ETHERNET_SOURCE_INVALID"),
            (33, "ICMPV4_ETHERNET_DESTINATION_NOT_LOCAL"),
            (34, "NAT44_UDP_RUNTIME_UNAVAILABLE"),
            (35, "NAT44_UDP_CONFIG_MISMATCH"),
            (36, "NAT44_UDP_UNSUPPORTED_TRANSPORT"),
            (37, "NAT44_UDP_HAIRPIN_DISABLED"),
            (38, "NAT44_UDP_NON_ATOMIC_IPV4_UNSUPPORTED"),
            (39, "NAT44_UDP_HEADER_TRUNCATED"),
            (40, "NAT44_UDP_LENGTH_TOO_SMALL"),
            (41, "NAT44_UDP_LENGTH_EXCEEDS_IPV4_PAYLOAD"),
            (42, "NAT44_UDP_SOURCE_PORT_ZERO"),
            (43, "NAT44_UDP_SOURCE_FORBIDDEN"),
            (44, "NAT44_UDP_REVERSE_AUTHORITY_MISMATCH"),
            (45, "NAT44_UDP_MAPPING_MISS"),
            (46, "NAT44_UDP_FILTER_DENIED"),
            (47, "NAT44_UDP_MAPPING_TABLE_FULL"),
            (48, "NAT44_UDP_PEER_TABLE_FULL"),
            (49, "NAT44_UDP_PORT_EXHAUSTED"),
            (50, "NAT44_UDP_CLOCK_REGRESSION"),
            (51, "NAT44_UDP_WRONG_INGRESS"),
            (52, "NAT44_UDP_WRONG_EGRESS"),
            (53, "NAT44_EXTERNAL_TO_INTERNAL_BYPASS"),
            (54, "NAT44_TCP_RUNTIME_UNAVAILABLE"),
            (55, "NAT44_TCP_CONFIG_MISMATCH"),
            (56, "NAT44_TCP_UNSUPPORTED_TRANSPORT"),
            (57, "NAT44_TCP_HAIRPIN_DISABLED"),
            (58, "NAT44_TCP_NON_ATOMIC_IPV4_UNSUPPORTED"),
            (59, "NAT44_TCP_HEADER_TRUNCATED"),
            (60, "NAT44_TCP_DATA_OFFSET_TOO_SMALL"),
            (61, "NAT44_TCP_DATA_OFFSET_EXCEEDS_IPV4_PAYLOAD"),
            (62, "NAT44_TCP_CHECKSUM_INVALID"),
            (63, "NAT44_TCP_SOURCE_PORT_ZERO"),
            (64, "NAT44_TCP_SOURCE_FORBIDDEN"),
            (65, "NAT44_TCP_REVERSE_AUTHORITY_MISMATCH"),
            (66, "NAT44_TCP_MAPPING_MISS"),
            (67, "NAT44_TCP_SESSION_MISS"),
            (68, "NAT44_TCP_INVALID_INITIAL_FLAGS"),
            (69, "NAT44_TCP_MAPPING_TABLE_FULL"),
            (70, "NAT44_TCP_SESSION_TABLE_FULL"),
            (71, "NAT44_TCP_PORT_EXHAUSTED"),
            (72, "NAT44_TCP_CLOCK_REGRESSION"),
            (73, "NAT44_TCP_WRONG_INGRESS"),
            (74, "NAT44_TCP_WRONG_EGRESS"),
            (75, "NAT44_COMBINED_REALM_MISMATCH"),
            (76, "NAT44_ICMPV4_WRONG_INGRESS"),
            (77, "NAT44_ICMPV4_OUTER_OPTIONS_UNSUPPORTED"),
            (78, "NAT44_ICMPV4_OUTER_FRAGMENT_UNSUPPORTED"),
            (79, "NAT44_ICMPV4_OUTER_TTL_EXPIRED"),
            (80, "NAT44_ICMPV4_HEADER_TRUNCATED"),
            (81, "NAT44_ICMPV4_CHECKSUM_INVALID"),
            (82, "NAT44_ICMPV4_QUOTE_TRUNCATED"),
            (83, "NAT44_ICMPV4_QUOTED_VERSION_UNSUPPORTED"),
            (84, "NAT44_ICMPV4_QUOTED_IHL_TOO_SMALL"),
            (85, "NAT44_ICMPV4_QUOTED_HEADER_TRUNCATED"),
            (86, "NAT44_ICMPV4_QUOTED_TOTAL_LENGTH_TOO_SMALL"),
            (87, "NAT44_ICMPV4_QUOTED_CHECKSUM_INVALID"),
            (88, "NAT44_ICMPV4_QUOTED_FRAGMENT_UNSUPPORTED"),
            (89, "NAT44_ICMPV4_QUOTED_PROTOCOL_UNSUPPORTED"),
            (90, "NAT44_ICMPV4_QUOTED_PUBLIC_SOURCE_MISMATCH"),
            (91, "NAT44_ICMPV4_TCP_CHECKSUM_PARTIAL"),
            (92, "NAT44_ICMPV4_WRONG_EGRESS"),
            (93, "NAT44_ICMPV4_SOURCE_FORBIDDEN"),
            (94, "FIREWALL_RUNTIME_UNAVAILABLE"),
            (95, "FIREWALL_CONFIG_MISMATCH"),
            (96, "FIREWALL_UNSUPPORTED_PROTOCOL"),
            (97, "FIREWALL_IPV4_OPTIONS_UNSUPPORTED"),
            (98, "FIREWALL_FRAGMENT_UNSUPPORTED"),
            (99, "FIREWALL_TCP_HEADER_TRUNCATED"),
            (100, "FIREWALL_TCP_DATA_OFFSET_TOO_SMALL"),
            (101, "FIREWALL_TCP_DATA_OFFSET_EXCEEDS_IPV4_PAYLOAD"),
            (102, "FIREWALL_TCP_CHECKSUM_INVALID"),
            (103, "FIREWALL_TCP_PORT_ZERO"),
            (104, "FIREWALL_UDP_HEADER_TRUNCATED"),
            (105, "FIREWALL_UDP_LENGTH_TOO_SMALL"),
            (106, "FIREWALL_UDP_LENGTH_EXCEEDS_IPV4_PAYLOAD"),
            (107, "FIREWALL_UDP_CHECKSUM_INVALID"),
            (108, "FIREWALL_UDP_DESTINATION_PORT_ZERO"),
            (109, "FIREWALL_RULE_DENIED"),
            (110, "FIREWALL_DEFAULT_DENIED"),
            (111, "FIREWALL_TCP_INVALID_INITIAL_FLAGS"),
            (112, "FIREWALL_STATE_TABLE_FULL"),
            (113, "FIREWALL_CLOCK_REGRESSION"),
            (114, "FIREWALL_RELATED_ICMPV4_UNSUPPORTED"),
            (115, "FIREWALL_ROUTE_UNAVAILABLE"),
            (116, "FIREWALL_RELATED_ICMPV4_STATE_MISS"),
            (117, "IPV4_INGRESS_INTERFACE_UNKNOWN"),
            (118, "IPV4_ETHERNET_SOURCE_ZERO"),
            (119, "IPV4_ETHERNET_SOURCE_BROADCAST"),
            (120, "IPV4_ETHERNET_SOURCE_MULTICAST"),
            (121, "IPV4_ETHERNET_DESTINATION_ZERO"),
            (122, "IPV4_ETHERNET_DESTINATION_BROADCAST"),
            (123, "IPV4_ETHERNET_DESTINATION_MULTICAST"),
            (124, "IPV4_SOURCE_UNSPECIFIED_NETWORK"),
            (125, "IPV4_SOURCE_LOOPBACK"),
            (126, "IPV4_SOURCE_MULTICAST"),
            (127, "IPV4_SOURCE_LIMITED_BROADCAST"),
            (128, "IPV4_SOURCE_CLASS_E"),
            (129, "IPV4_SOURCE_NETWORK_ADDRESS"),
            (130, "IPV4_SOURCE_DIRECTED_BROADCAST"),
            (131, "IPV4_DESTINATION_UNSPECIFIED_NETWORK"),
            (132, "IPV4_DESTINATION_LOOPBACK"),
            (133, "IPV4_DESTINATION_MULTICAST"),
            (134, "IPV4_DESTINATION_LIMITED_BROADCAST"),
            (135, "IPV4_DESTINATION_CLASS_E"),
            (136, "IPV4_DESTINATION_NETWORK_ADDRESS"),
            (137, "IPV4_DESTINATION_DIRECTED_BROADCAST"),
            (138, "ETHERNET_DESTINATION_NOT_LOCAL"),
            (139, "ARP_INGRESS_INTERFACE_UNKNOWN"),
            (140, "ARP_ETHERNET_SOURCE_ZERO"),
            (141, "ARP_ETHERNET_SOURCE_BROADCAST"),
            (142, "ARP_ETHERNET_SOURCE_MULTICAST"),
            (143, "ARP_ETHERNET_DESTINATION_ZERO"),
            (144, "ARP_ETHERNET_DESTINATION_MULTICAST"),
            (145, "IPV4_SOURCE_LOCAL_ADDRESS"),
            (146, "ICMPV4_ECHO_DISABLED"),
            (147, "NAT44_UDP_HAIRPIN_FILTERED"),
            (148, "NAT44_TCP_HAIRPIN_FILTERED"),
            (149, "NAT44_ICMPV4_QUOTED_REMOTE_LOCAL"),
            (150, "NAT44_TCP_INBOUND_REMOTE_QUOTA_EXCEEDED"),
            (151, "NAT44_ICMPV4_OUTER_DESTINATION_MISMATCH"),
            (152, "NAT44_ICMPV4_INSIDE_SOURCE_MISMATCH"),
            (153, "NAT44_ICMPV4_END_HOST_SOURCE_MISMATCH"),
            (154, "ARP_SENDER_NOT_ON_LINK"),
            (155, "NAT44_UDP_HOST_QUOTA_EXCEEDED"),
            (156, "NAT44_TCP_HOST_QUOTA_EXCEEDED"),
            (157, "NAT44_ICMPV4_TRANSLATED_RATE_LIMITED"),
            (158, "NAT44_ICMPV4_FRAG_NEEDED_MTU_INVALID"),
            (159, "NAT44_ICMP_RUNTIME_UNAVAILABLE"),
            (160, "NAT44_ICMP_CONFIG_MISMATCH"),
            (161, "NAT44_ICMP_TYPE_UNSUPPORTED"),
            (162, "NAT44_ICMP_FRAGMENT_UNSUPPORTED"),
            (163, "NAT44_ICMP_HEADER_TRUNCATED"),
            (164, "NAT44_ICMP_CODE_INVALID"),
            (165, "NAT44_ICMP_CHECKSUM_INVALID"),
            (166, "NAT44_ICMP_SOURCE_FORBIDDEN"),
            (167, "NAT44_ICMP_REVERSE_AUTHORITY_MISMATCH"),
            (168, "NAT44_ICMP_MAPPING_MISS"),
            (169, "NAT44_ICMP_FILTER_DENIED"),
            (170, "NAT44_ICMP_MAPPING_TABLE_FULL"),
            (171, "NAT44_ICMP_PEER_TABLE_FULL"),
            (172, "NAT44_ICMP_IDENTIFIER_EXHAUSTED"),
            (173, "NAT44_ICMP_HOST_QUOTA_EXCEEDED"),
            (174, "NAT44_ICMP_CLOCK_REGRESSION"),
            (175, "NAT44_ICMP_WRONG_INGRESS"),
            (176, "NAT44_ICMP_WRONG_EGRESS"),
            (177, "FIREWALL_ICMP_QUERY_INVALID"),
            (178, "FIREWALL_ICMP_REPLY_WITHOUT_REQUEST"),
            (179, "NAT44_UDP_HOST_PEER_QUOTA_EXCEEDED"),
            (180, "NAT44_TCP_HOST_SESSION_QUOTA_EXCEEDED"),
            (181, "NAT44_ICMP_HOST_PEER_QUOTA_EXCEEDED"),
            (182, "IPV4_FRAGMENTATION_NEEDED"),
            (183, "IPV4_FRAGMENTATION_REQUIRED"),
            (184, "ICMPV4_ECHO_REPLY_EXCEEDS_MTU"),
            (185, "IPV4_FRAME_EXCEEDS_MTU"),
            (186, "IPV4_FRAGMENTATION_TOO_MANY_FRAGMENTS"),
            (187, "IPV4_FRAGMENTATION_QUEUE_FULL"),
            (188, "IPV4_FRAGMENTATION_DATAGRAM_TOO_LARGE"),
            (189, "IPV4_FRAGMENTATION_OFFSET_OVERFLOW"),
            (190, "IPV4_FRAGMENT_FIRST_DENIED"),
            (191, "IPV4_FRAGMENT_DUPLICATE_FIRST"),
            (192, "IPV4_FRAGMENT_TRANSPORT_HEADER_OVERLAP"),
            (193, "IPV4_FRAGMENT_MALFORMED"),
            (194, "IPV4_FRAGMENT_TABLE_FULL"),
            (195, "IPV4_FRAGMENT_HOST_LIMIT"),
            (196, "IPV4_FRAGMENT_HOLD_FULL"),
            (197, "IPV4_FRAGMENT_HOST_HOLD_LIMIT"),
            (198, "IPV4_FRAGMENT_HOLD_TOO_LARGE"),
            (199, "IPV4_FRAGMENT_INGRESS_LIMIT"),
            (200, "IPV4_FRAGMENT_DATAGRAM_HOLD_LIMIT"),
            (201, "ARP_HOLD_FULL"),
            (202, "ARP_HOLD_HOST_LIMIT"),
            (203, "ARP_HOLD_TOO_LARGE"),
            (204, "ARP_HOLD_INGRESS_LIMIT"),
            (205, "IPV4_LOCAL_PROTOCOL_UNREACHABLE"),
            (206, "IPV4_LOCAL_UDP_PORT_UNREACHABLE"),
            (207, "IPV4_LOCAL_UDP_INVALID"),
            (208, "IPV4_LOCAL_TCP_UNSUPPORTED"),
            (209, "IPV4_SOURCE_VALIDATION_FAILED"),
            (210, "IPV4_INPUT_FIREWALL_RULE_DENIED"),
            (211, "IPV4_INPUT_FIREWALL_DEFAULT_DENIED"),
            (212, "IPV6_HEADER_TRUNCATED"),
            (213, "IPV6_VERSION_UNSUPPORTED"),
            (214, "IPV6_PAYLOAD_LENGTH_EXCEEDS_PACKET"),
            (215, "IPV6_INGRESS_INTERFACE_UNKNOWN"),
            (216, "IPV6_ETHERNET_ADDRESS_INVALID"),
            (217, "IPV6_SOURCE_INVALID"),
            (218, "IPV6_DESTINATION_NOT_FORWARDED"),
            (219, "IPV6_HOP_LIMIT_EXPIRED"),
            (220, "IPV6_PACKET_TOO_BIG"),
            (221, "IPV6_LOCAL_UNSUPPORTED"),
            (222, "IPV6_CONTROL_QUEUE_FULL"),
            (223, "VLAN_UNKNOWN"),
            (224, "VLAN_NO_ROOM"),
            (225, "VRF_LEAK_INTO_SERVICES"),
            (226, "IPV6_FORWARDING_BLOCKED"),
            (227, "TUNNEL_INNER_INVALID"),
            (228, "TUNNEL_NO_ROOM"),
            (229, "TUNNEL_NO_ROUTE"),
            (230, "TUNNEL_MTU_EXCEEDED"),
            (231, "TUNNEL_WRONG_INGRESS"),
            (232, "PPPOE_MALFORMED"),
            (233, "PPPOE_UNKNOWN_SESSION"),
            (234, "PPPOE_NOT_IP"),
            (235, "PPPOE_NO_ROOM"),
            (236, "WIREGUARD_OUTER_INVALID"),
            (237, "WIREGUARD_UNKNOWN_SESSION"),
            (238, "WIREGUARD_WRONG_ENDPOINT"),
            (239, "WIREGUARD_AUTHENTICATION"),
            (240, "WIREGUARD_REPLAY"),
            (241, "WIREGUARD_INNER_INVALID"),
            (242, "WIREGUARD_NOT_ALLOWED"),
            (243, "WIREGUARD_NO_ROOM"),
            (244, "WIREGUARD_KEEPALIVE"),
            (245, "WIREGUARD_NO_PEER"),
            (246, "WIREGUARD_NO_SESSION"),
            (247, "WIREGUARD_NO_ROUTE"),
            (248, "WIREGUARD_QUEUE_FULL"),
            (249, "WIREGUARD_UNDERLYING_UNSUPPORTED"),
            (250, "WIREGUARD_MTU_EXCEEDED"),
            (251, "FIREWALL_ICMPV6_UNRELATED"),
            (252, "ROUTE_DISCARD"),
            (253, "NAT44_IPV4_ID_RATE_EXCEEDED"),
            (254, "BRIDGE_DROPPED"),
            (255, "OVERLAY_INVALID"),
            (256, "OVERLAY_UNKNOWN_PEER"),
            (257, "OVERLAY_MTU_EXCEEDED"),
            (258, "OVERLAY_NO_ROUTE"),
            (259, "OVERLAY_UNDERLAY_UNSUPPORTED"),
            (260, "OVERLAY_NO_ROOM"),
            (261, "SRV6_HEADER_INVALID"),
            (262, "SRV6_PARAMETER_PROBLEM"),
            (263, "SRV6_NO_ROOM"),
            (264, "SRV6_VRF_UNKNOWN"),
            (265, "SRV6_TO_ROUTER"),
            (266, "SRV6_NO_ROUTE"),
            (267, "SRV6_MTU_EXCEEDED"),
            (268, "BRIDGE_MEMBER_MTU_EXCEEDED"),
        ];
        let actual = DropReason::ALL;
        assert_eq!(actual.len(), expected.len());
        for (reason, &(discriminant, code)) in actual.iter().zip(&expected) {
            assert_eq!(*reason as u16, discriminant);
            assert_eq!(reason.code(), code);
            assert_eq!(DropReason::from_code(discriminant), Some(*reason));
        }
        assert_eq!(DropReason::from_code(0), None);
        assert_eq!(DropReason::from_code(269), None);
    }

    /// `DropReason::ALL` lists every declared variant: a new variant fails
    /// this test until it is appended to `ALL` (and to the code table above).
    #[test]
    fn drop_reason_all_lists_every_declared_variant_in_order() {
        let source = include_str!("forwarding.rs");
        let body = source
            .split_once("pub enum DropReason {")
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        let declared: Vec<String> = body
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .map(|line| line.split_once(" = ").unwrap().0.to_owned())
            .collect();
        let listed: Vec<String> = DropReason::ALL.iter().map(|r| format!("{r:?}")).collect();
        assert_eq!(declared, listed);
    }
}

/// The bitmap of [`ForwardingSnapshot::with_kernel_ingress_bits`] for `kernel`.
#[must_use]
pub fn kernel_ingress_bits(kernel: &[IfId]) -> Vec<u64> {
    let words = kernel
        .iter()
        .map(|id| usize::from(id.0) / 64 + 1)
        .max()
        .unwrap_or(0);
    let mut bits = vec![0_u64; words];
    for id in kernel {
        let id = usize::from(id.0);
        bits[id / 64] |= 1 << (id % 64);
    }
    bits
}

#[cfg(test)]
mod kernel_ingress_bits_tests {
    use super::*;

    /// The bitmap names exactly the listed interfaces, across words.
    #[test]
    fn the_bitmap_answers_as_the_list_does() {
        for kernel in [
            vec![],
            vec![IfId(0)],
            vec![IfId(2), IfId(63), IfId(64), IfId(65)],
            vec![IfId(130), IfId(7), IfId(129)],
        ] {
            let bits = kernel_ingress_bits(&kernel);
            let list = ForwardingSnapshot::new(&[], &[], &[], &[])
                .expect("empty tables")
                .with_kernel_ingress(&kernel);
            let both = list.with_kernel_ingress_bits(&bits);
            for id in 0..200 {
                let id = IfId(id);
                assert_eq!(list.is_kernel_ingress(id), kernel.contains(&id));
                // An empty bitmap falls back to the list.
                assert_eq!(both.is_kernel_ingress(id), kernel.contains(&id), "{id:?}");
            }
        }
    }
}
