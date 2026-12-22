//! SRv6: the router's own SIDs (segment identifiers), and SR policies.
//!
//! A [`Srv6Table`] given with
//! [`with_srv6`](crate::ForwardingSnapshot::with_srv6) holds the router's local SIDs
//! and its policies. A route whose interface is a policy's sends its packets
//! inside the policy's outer headers (H.Encaps).
//! An IPv6 packet that arrives in the default VRF, to the receiving interface's MAC
//! address, whose destination is one of them is handled by the SID's behaviour
//! before it is routed; every other packet is left alone (a transit node does not
//! look at the Segment Routing Header, RFC 8754 section 4.2).
//!
//! # Standards
//!
//! - RFC 8754 section 2: the Segment Routing Header (Routing Type 4) is read: Hdr Ext
//!   Len, Segments Left, Last Entry and the Segment List. Its flags, tag and TLVs
//!   are not looked at (section 4.3.1.1.1: no TLV processing is configured).
//! - RFC 8754 section 4.3.1.1 and RFC 8986 section 4.1 (End): with Segments Left
//!   0 the next header is processed; otherwise a Hop Limit of 1 or less gets Time
//!   Exceeded (code 0), and a Last Entry beyond the header or a Segments Left
//!   above Last Entry + 1 gets Parameter Problem code 0 pointing at Segments Left.
//!   Otherwise Segments Left is decremented, Segment List[Segments Left] becomes the
//!   destination and the packet is routed in the default VRF; the routing
//!   decrements the Hop Limit (S12). A new destination that is again a local SID is
//!   handled again, up to [`MAX_LOCAL_SEGMENTS`] times in all, each decrementing the
//!   Hop Limit once more.
//! - RFC 8986 section 4.2 (End.X): the same, but the packet leaves through the
//!   SID's interface to its next hop, without a route lookup.
//! - RFC 8986 section 4.6 (End.DT6) and 4.7 (End.DT4): a Segments Left other than
//!   0 gets Parameter Problem code 0 pointing at Segments Left. An upper-layer
//!   header 41 (End.DT6) or 4 (End.DT4) is unwrapped: the outer IPv6 header and its
//!   extension headers are taken off and the inner packet is routed in the SID's
//!   VRF, as a packet received on the same interface (its TTL or Hop Limit is
//!   decremented as any forwarded packet's).
//! - RFC 8986 section 4.8 (End.DT46): as End.DT4 and End.DT6, for either inner
//!   packet. Sections 4.4 (End.DX6) and 4.5 (End.DX4): the same checks and
//!   unwrapping, but the inner packet goes out of the SID's interface to its next
//!   hop without a route lookup, as forwarded in that interface's VRF.
//! - RFC 8986 section 4.9 (End.DX2): a packet that reaches an SRv6 L2 interface's
//!   SID after another of the router's SIDs (End with a Segment Routing Header)
//!   loses its outer headers here, and its frame goes through the interface's
//!   bridge; Segments Left other than 0 or another upper-layer header than 143 get
//!   Parameter Problem as for the other behaviours that unwrap. (A packet straight
//!   to that SID is taken with the other bridge members' outer packets,
//!   `crate::overlay`.)
//! - RFC 8986 section 4.16 (flavors of End and End.X): PSP (4.16.1) takes the
//!   Segment Routing Header off once Segments Left reaches 0 (the Next Header
//!   before it takes its next header, the Payload Length its length less); USD
//!   (4.16.3) unwraps an inner IPv4 or IPv6 packet when no segment is left, End's
//!   routed in the default VRF and End.X's sent to its next hop. USP (4.16.2) is
//!   accepted: it would pop the header before the upper-layer header is
//!   processed, but no upper-layer header is processed (below), so it changes
//!   nothing.
//! - RFC 9800 section 4.1 (NEXT-CSID flavor of End and End.X): a SID of a locator
//!   block and one CSID; when the destination has a non-zero argument (the bits
//!   after them), the Hop Limit is checked as for End, the argument is shifted to
//!   follow the block and the rest zeroed, and the packet goes on (End: routed,
//!   or handled again when the new destination is the router's; End.X: to its next
//!   hop) without reading the Segment Routing Header. With no argument the
//!   behaviour reads the Segment Routing Header as without the flavor.
//! - RFC 8986 section 6 (counters): every packet a local SID handles is recorded
//!   (its index in the [`Srv6Table`] and its length from the IPv6 header) as
//!   [`crate::TraceEvent::Srv6Sid`], once for each SID it goes through; the trace
//!   sink keeps the counts. An SRv6 L2 interface's SID (End.DX2) is not counted.
//! - RFC 8986 section 4.1.1 and RFC 8754 section 4.3.1.2: any other upper-layer
//!   header, or No Next Header, gets Parameter Problem code 4 (SR Upper-layer
//!   Header Error) pointing at it. No upper-layer header is allowed by
//!   configuration, so an Echo Request to a SID is answered with this error too.
//! - RFC 8200 section 4.4: a Routing header of another type in a packet to a SID is
//!   stepped over when its Segments Left is 0, and gets Parameter Problem code 0
//!   pointing at its Routing Type otherwise.
//! - RFC 8200 section 4: Hop-by-Hop and Destination Options headers are stepped
//!   over, at most [`MAX_EXTENSION_HEADERS`] extension headers in all; a Hop-by-Hop
//!   header anywhere but right after the IPv6 header drops the packet (section
//!   4.3). No ICMPv6 error goes to a source that is one of the router's addresses
//!   (as the IPv6 checks drop such packets silently).
//! - RFC 8986 section 5.1 (H.Encaps) and RFC 8754 section 4.1: a packet routed to
//!   a policy's interface (its TTL or Hop Limit already decremented, S05) gets an
//!   outer IPv6 header from the policy's source to its first segment and a Segment
//!   Routing Header with the segments, last first, Segments Left and Last Entry n - 1;
//!   with one segment the header is left out. Section 5.2 (H.Encaps.Red) and RFC 8754
//!   section 4.1.1: the first segment left out of it, Last Entry n - 2. The outer
//!   packet is routed in the default VRF.
//! - RFC 2473 section 6.3: the outer Hop Limit is the router's own, 64. RFC 2983's
//!   uniform model: the inner TOS or Traffic Class is copied to the outer Traffic
//!   Class. RFC 6437 and RFC 8754 section 5.5: the outer flow label is a hash of the
//!   inner flow (its addresses, and ports for TCP and UDP), never 0.
//! - RFC 8754 section 5.3 and RFC 2473 section 7: the outer packet is never
//!   fragmented. The most a policy carries is the underlying interface's MTU less the
//!   outer headers; a longer IPv6 packet gets Packet Too Big with that MTU, and a
//!   longer IPv4 one Fragmentation Needed (DF set) or is fragmented before it is
//!   wrapped (DF clear), as for the IPv4 in IPv6 tunnels.
//!
//! Deviations:
//!
//! - The SIDs are the default VRF's; the router does not take SIDs in another VRF.
//! - A frame End.DX2 takes after another SID is dropped when it is for the bridge's
//!   own interface.
//! - End.X with USD routes an inner IPv4 packet in the default VRF: its next hop is
//!   an IPv6 address.
//! - A fragment to a SID (a Fragment header before the upper-layer header) is
//!   dropped: it is not put back together.
//! - No HMAC (RFC 8754 section 2.1.2) is checked, and the source address is not
//!   checked (RFC 8754 section 5.1 places that in the access lists at the edges of
//!   the SR domain; the forward firewall can do it for traffic it guards).
//! - A packet unwrapped by End.DT4, End.DT6 or End.DT46 whose inner destination is the
//!   router's (in the SID's VRF) is dropped, not delivered: its way to the kernel
//!   follows the VRF of the interface it came in on.
//! - A SID whose VRF the snapshot does not have drops its packets.
//! - The forward firewall does not take what a SID unwraps as the answer to a flow
//!   that left through a policy: it sees the unwrapped packet come in on the
//!   interface below, and the flow went out of the policy's own interface. With a
//!   firewall in the default VRF, the answers to what a policy of that VRF carries
//!   need a rule of their own, for the interface below.
//! - A packet unwrapped by End.DX4 or End.DX6 whose inner destination is the
//!   router's (in the VRF of the SID's interface) is dropped, as for End.DT4 and
//!   End.DT6. So is an inner Neighbor Discovery packet, for every behaviour that
//!   unwraps.
//! - An outer packet that would leave through a tunnel or another policy is
//!   dropped; no flags, tag or TLVs are put in the Segment Routing Header.
//! - The outer packet is never fragmented, even when what a policy carries is less
//!   than 1280 (RFC 2473 section 7.1 would fragment it then): Packet Too Big may
//!   report less than the IPv6 minimum MTU. The SR domain's links are to be larger
//!   (RFC 8754 section 5.3).
//! - The outer packet does not go through the default VRF's forward firewall.
//! - End.DX6 drops an inner packet to a link-local destination, and answers one
//!   from a link-local source with Destination Unreachable (beyond scope of source
//!   address): the SID's next hop is used as a route's would be, not as a link.
//! - No ICMPv4 Redirect is sent for a packet a SID unwrapped, though it may leave
//!   by the interface it came in on.
//! - The ICMPv6 errors are rate limited and routed as the others (`crate::ipv6`).

use crate::{DropReason, IfId, MacAddress, PacketLease, PacketSlot, TraceEvent, TraceSink};

const ETHERNET: usize = 14;
const IPV6_HEADER: usize = 40;
const IPV4_ETHERTYPE: [u8; 2] = [0x08, 0x00];
const IPV6_ETHERTYPE: [u8; 2] = [0x86, 0xdd];
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const DESTINATION_OPTIONS: u8 = 60;
const IPV4: u8 = 4;
const IPV6: u8 = 41;
const ICMPV6: u8 = 58;
/// The upper-layer header of an Ethernet frame (RFC 8986 section 10.1).
const ETHERNET_FRAME: u8 = 143;
/// The Routing Type of the Segment Routing Header (RFC 8754 section 2).
const SEGMENT_ROUTING: u8 = 4;
const TIME_EXCEEDED: u8 = 3;
const PARAMETER_PROBLEM: u8 = 4;
/// Parameter Problem code 0: erroneous header field encountered.
const ERRONEOUS_FIELD: u8 = 0;
/// Parameter Problem code 4: SR Upper-layer Header Error (RFC 8754 section 4.3.1.2).
const SR_UPPER_LAYER: u8 = 4;

/// Extension headers stepped over in a packet to a SID, at most.
const MAX_EXTENSION_HEADERS: usize = 8;
/// Local SIDs one packet goes through in a row, at most.
const MAX_LOCAL_SEGMENTS: usize = 4;

/// What the router does with a packet to one of its SIDs (RFC 8986 section 4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Srv6Behaviour {
    /// End (section 4.1): on to the next segment, routed in the default VRF.
    End { flavors: Srv6Flavors },
    /// End.X (section 4.2): on to the next segment, out of `egress` to `next_hop`.
    EndX {
        egress: IfId,
        next_hop: [u8; 16],
        flavors: Srv6Flavors,
    },
    /// End.DT6 (section 4.6): the inner IPv6 packet, routed in VRF `vrf` (an index
    /// into the snapshots of [`with_vrfs`](crate::ForwardingSnapshot::with_vrfs)).
    EndDt6 { vrf: u16 },
    /// End.DT4 (section 4.7): the inner IPv4 packet, routed in VRF `vrf`.
    EndDt4 { vrf: u16 },
    /// End.DT46 (section 4.8): the inner IPv4 or IPv6 packet, routed in VRF `vrf`.
    EndDt46 { vrf: u16 },
    /// End.DX6 (section 4.4): the inner IPv6 packet, out of `egress` to `next_hop`.
    EndDx6 { egress: IfId, next_hop: [u8; 16] },
    /// End.DX4 (section 4.5): the inner IPv4 packet, out of `egress` to `next_hop`.
    EndDx4 { egress: IfId, next_hop: [u8; 4] },
    /// End.DX2 (section 4.9): the inner Ethernet frame, received on bridge member
    /// `member`. Made from an SRv6 L2 interface ([`crate::OverlayKind::Srv6L2`]),
    /// not given in a [`Srv6Table`].
    EndDx2 { member: IfId },
}

/// The flavors of End and End.X (RFC 8986 section 4.16).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Srv6Flavors {
    /// Penultimate Segment Pop: the Segment Routing Header comes off when its
    /// last segment becomes the destination.
    pub psp: bool,
    /// Ultimate Segment Pop: the header comes off before the upper-layer header
    /// is processed.
    pub usp: bool,
    /// Ultimate Segment Decapsulation: with no segment left, an inner IPv4 or IPv6
    /// packet is unwrapped (End: routed in the default VRF; End.X: to its next hop).
    pub usd: bool,
    /// NEXT-CSID (RFC 9800 section 4.1): the destination holds compressed SIDs
    /// after the locator block; the next one is shifted in before the Segment
    /// Routing Header is read.
    pub next_csid: Option<Srv6Csid>,
}

/// The structure of a compressed SID (RFC 9800 section 4.1): the locator block
/// length and the CSID (locator node and function) length, in bits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Srv6Csid {
    pub block: u8,
    pub csid: u8,
}

impl Srv6Csid {
    /// RFC 9800 4.1 S01 to S07 on the destination `da`: with a non-zero argument
    /// (the bits after the block and this CSID), the next CSID shifted to follow
    /// the block, the rest zero. `None` with no argument left.
    fn next(self, da: [u8; 16]) -> Option<[u8; 16]> {
        let block = u32::from(self.block);
        let taken = block + u32::from(self.csid);
        let v = u128::from_be_bytes(da);
        let argument = v.checked_shl(taken).unwrap_or(0);
        if argument == 0 {
            return None;
        }
        let block_mask = u128::MAX.checked_shl(128 - block).unwrap_or(0);
        let shifted = argument.checked_shr(block).unwrap_or(0);
        Some(((v & block_mask) | shifted).to_be_bytes())
    }
}

impl Srv6Behaviour {
    /// Whether the behaviour unwraps an inner packet of upper-layer header `next`.
    fn takes(self, next: u8) -> bool {
        match self {
            Self::End { flavors } | Self::EndX { flavors, .. } => {
                flavors.usd && (next == IPV4 || next == IPV6)
            }
            Self::EndDt4 { .. } | Self::EndDx4 { .. } => next == IPV4,
            Self::EndDt6 { .. } | Self::EndDx6 { .. } => next == IPV6,
            Self::EndDt46 { .. } => next == IPV4 || next == IPV6,
            Self::EndDx2 { .. } => next == ETHERNET_FRAME,
        }
    }
}

/// One local SID: the addresses `prefix/len` (a SID, or a SID with its arguments).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Srv6Sid {
    prefix: [u8; 16],
    len: u8,
    behaviour: Srv6Behaviour,
}

/// Why a SID or SID table was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Srv6Error {
    PrefixLengthTooLong,
    HostBitsSet,
    /// Two SIDs for the same prefix.
    DuplicateSid,
    /// A policy with no segment, or more than 8 (the outer headers must fit the
    /// room the backends leave in front of a frame).
    SegmentCount,
    /// Two policies for the same interface.
    DuplicatePolicy,
    /// A NEXT-CSID SID whose length is not its block's and CSID's, or a CSID of no
    /// bits.
    CsidLength,
    /// A policy's source or segment that is no global unicast address.
    Address,
}

impl Srv6Sid {
    pub fn new(prefix: [u8; 16], len: u8, behaviour: Srv6Behaviour) -> Result<Self, Srv6Error> {
        if len > 128 {
            return Err(Srv6Error::PrefixLengthTooLong);
        }
        if masked(prefix, len) != prefix {
            return Err(Srv6Error::HostBitsSet);
        }
        if let Srv6Behaviour::End { flavors } | Srv6Behaviour::EndX { flavors, .. } = behaviour {
            if let Some(csid) = flavors.next_csid {
                if csid.csid == 0 || u16::from(csid.block) + u16::from(csid.csid) != u16::from(len)
                {
                    return Err(Srv6Error::CsidLength);
                }
            }
        }
        Ok(Self {
            prefix,
            len,
            behaviour,
        })
    }
}

/// The router's SRv6 tables.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Srv6Table {
    /// Longest prefix first.
    sids: Box<[Srv6Sid]>,
    policies: Box<[Srv6Policy]>,
}

impl Srv6Table {
    pub fn new(mut sids: Vec<Srv6Sid>) -> Result<Self, Srv6Error> {
        sids.sort_by(|a, b| b.len.cmp(&a.len).then(a.prefix.cmp(&b.prefix)));
        if sids
            .windows(2)
            .any(|w| w[0].len == w[1].len && w[0].prefix == w[1].prefix)
        {
            return Err(Srv6Error::DuplicateSid);
        }
        Ok(Self {
            sids: sids.into(),
            policies: Box::new([]),
        })
    }

    /// The same table with `policies`, each on its own interface.
    pub fn with_policies(mut self, mut policies: Vec<Srv6Policy>) -> Result<Self, Srv6Error> {
        policies.sort_unstable_by_key(|p| p.interface);
        if policies
            .windows(2)
            .any(|w| w[0].interface == w[1].interface)
        {
            return Err(Srv6Error::DuplicatePolicy);
        }
        self.policies = policies.into();
        Ok(self)
    }

    /// The policy whose interface is `interface`.
    pub(crate) fn policy(&self, interface: IfId) -> Option<&Srv6Policy> {
        self.policies
            .binary_search_by_key(&interface, |p| p.interface)
            .ok()
            .map(|at| &self.policies[at])
    }

    /// The SID `destination` is to, and its index in [`Self::sids`].
    fn sid(&self, destination: [u8; 16]) -> Option<(usize, &Srv6Sid)> {
        self.sids
            .iter()
            .enumerate()
            .find(|(_, sid)| masked(destination, sid.len) == sid.prefix)
    }

    /// The local SIDs (prefix and length), in the order of the indexes of
    /// [`crate::TraceEvent::Srv6Sid`].
    pub fn sids(&self) -> impl Iterator<Item = ([u8; 16], u8)> + '_ {
        self.sids.iter().map(|sid| (sid.prefix, sid.len))
    }
}

fn masked(address: [u8; 16], len: u8) -> [u8; 16] {
    let bits = u128::from_be_bytes(address);
    let mask = u128::MAX
        .checked_shl(128 - u32::from(len.min(128)))
        .unwrap_or(0);
    (bits & mask).to_be_bytes()
}

/// What [`receive`] did with a packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Received {
    /// Not to a local SID: left as it was.
    NotSid,
    /// On to its next segment, its destination rewritten: routed in the default
    /// VRF, or out of the interface and to the next hop `via` (End.X).
    Forward { via: Option<(IfId, [u8; 16])> },
    /// Unwrapped by End.DX2: the inner frame is received on bridge member `member`
    /// (the packet's ingress is set to it).
    ToMember { member: IfId },
    /// Unwrapped: the inner packet (Ethernet kept) is routed in VRF `vrf`, or,
    /// with `via` (End.DX4 and End.DX6), goes out of that interface to that next
    /// hop (an IPv4 address in the first four bytes for End.DX4).
    Unwrapped {
        vrf: u16,
        via: Option<(IfId, [u8; 16])>,
    },
}

/// Why [`receive`] did not pass a packet on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Rejected {
    Drop(DropReason),
    /// Dropped, with an ICMPv6 error of this type, code and parameter to send
    /// about the packet (as received, or as the SIDs before rewrote it).
    Error(DropReason, u8, u8, u32),
}

/// The headers of a packet to a SID, as [`walk`] found them.
enum Chain {
    /// A Segment Routing Header at this offset (in the frame) with Segments Left
    /// other than 0, and the offset of the Next Header field that names it.
    Segments(usize, usize),
    /// The upper-layer header (or No Next Header): its type and offset.
    Upper(u8, usize),
}

/// Handles `packet` when it is to one of the router's SIDs: see the module
/// documentation. Only `snapshot`'s (the default VRF's) packets are looked at.
pub(crate) fn receive<S: PacketSlot, T: TraceSink>(
    packet: &mut PacketLease<S>,
    snapshot: &crate::ForwardingSnapshot<'_>,
    trace: &mut T,
) -> Result<Received, Rejected> {
    let table = snapshot.srv6;
    let members = snapshot.overlays.iter().any(|o| {
        matches!(
            o.kind,
            crate::OverlayKind::Srv6L2 { .. } | crate::OverlayKind::Srv6Evpn { .. }
        )
    });
    if table.is_none_or(|t| t.sids.is_empty()) && !members {
        return Ok(Received::NotSid);
    }
    // With the SID's index in the table, for its counters (none for an L2 one).
    let lookup = |destination: [u8; 16]| -> Option<(Option<u16>, Srv6Sid)> {
        // An SRv6 L2 interface's SID (a /128) first: a NEXT-CSID SID's prefix may
        // cover it.
        let member = snapshot.overlays.iter().find_map(|o| match o.kind {
            crate::OverlayKind::Srv6L2 { sid, .. } if sid == destination => Some(Srv6Sid {
                prefix: sid,
                len: 128,
                behaviour: Srv6Behaviour::EndDx2 {
                    member: o.interface,
                },
            }),
            // End.DT2U and End.DT2M take the frame to the member as End.DX2 does;
            // its bridge then looks up and floods.
            crate::OverlayKind::Srv6Evpn {
                unicast, multicast, ..
            } if unicast == destination || multicast == destination => Some(Srv6Sid {
                prefix: destination,
                len: 128,
                behaviour: Srv6Behaviour::EndDx2 {
                    member: o.interface,
                },
            }),
            _ => None,
        });
        match member {
            Some(sid) => Some((None, sid)),
            None => table
                .and_then(|t| t.sid(destination))
                .map(|(at, sid)| (u16::try_from(at).ok(), *sid)),
        }
    };
    let ingress = packet.ingress();
    if snapshot.vrf_of(ingress) != 0 || snapshot.is_kernel_ingress(ingress) {
        return Ok(Received::NotSid);
    }
    let bytes = packet.bytes_mut();
    if bytes.len() < ETHERNET + IPV6_HEADER || bytes[12..14] != IPV6_ETHERTYPE {
        return Ok(Received::NotSid);
    }
    let ip = ETHERNET;
    if bytes[ip] >> 4 != 6 {
        return Ok(Received::NotSid);
    }
    let Some((mut index, mut sid)) = lookup(address(bytes, ip + 24)) else {
        return Ok(Received::NotSid);
    };
    // Only a frame sent to the receiving interface itself.
    let interface = snapshot
        .interface(ingress)
        .ok_or(Rejected::Drop(DropReason::Ipv6IngressInterfaceUnknown))?;
    if bytes[0..6] != interface.mac.0 {
        return Ok(Received::NotSid);
    }
    let payload = usize::from(u16::from_be_bytes([bytes[ip + 4], bytes[ip + 5]]));
    let end = ip + IPV6_HEADER + payload;
    if end > bytes.len() {
        return Err(Rejected::Drop(DropReason::Ipv6PayloadLengthExceedsPacket));
    }
    let mut end = end;
    for segment in 0..MAX_LOCAL_SEGMENTS {
        // RFC 8986 section 6: the packet counts for every SID it goes through.
        if let Some(index) = index {
            trace.record(TraceEvent::Srv6Sid {
                index,
                bytes: u32::try_from(end - ETHERNET).unwrap_or(u32::MAX),
            });
        }
        let bytes = &mut packet.bytes_mut()[..end];
        // NEXT-CSID (RFC 9800 4.1): the next compressed SID in the destination
        // comes first; the Segment Routing Header only when none is left.
        if let Srv6Behaviour::End { flavors } | Srv6Behaviour::EndX { flavors, .. } = sid.behaviour
        {
            if let Some(next) = flavors
                .next_csid
                .and_then(|csid| csid.next(address(bytes, ip + 24)))
            {
                // S02 to S04, counted as for End.
                if bytes[ip + 7] <= 1 + u8::from(segment > 0) {
                    return Err(Rejected::Error(
                        DropReason::Ipv6HopLimitExpired,
                        TIME_EXCEEDED,
                        0,
                        0,
                    ));
                }
                bytes[ip + 24..ip + 40].copy_from_slice(&next);
                if segment > 0 {
                    bytes[ip + 7] -= 1;
                }
                if let Srv6Behaviour::EndX {
                    egress, next_hop, ..
                } = sid.behaviour
                {
                    // What follows the packet in the frame (padding) is not sent on.
                    let _ = packet.truncate(end);
                    return Ok(Received::Forward {
                        via: Some((egress, next_hop)),
                    });
                }
                match lookup(next) {
                    Some(following) => {
                        (index, sid) = following;
                        continue;
                    }
                    None => {
                        let _ = packet.truncate(end);
                        return Ok(Received::Forward { via: None });
                    }
                }
            }
        }
        let chain = walk(bytes)?;
        match (sid.behaviour, chain) {
            (
                Srv6Behaviour::End { flavors } | Srv6Behaviour::EndX { flavors, .. },
                Chain::Segments(srh, before),
            ) => {
                // RFC 8986 4.1 S05: before anything is changed. For a further SID
                // in a row, the Hop Limit counts the decrement the routing after
                // this still makes.
                if bytes[ip + 7] <= 1 + u8::from(segment > 0) {
                    return Err(Rejected::Error(
                        DropReason::Ipv6HopLimitExpired,
                        TIME_EXCEEDED,
                        0,
                        0,
                    ));
                }
                next_segment(bytes, srh)?;
                // The routing after this decrements the Hop Limit once (S12 of the
                // first SID); each further SID in a row decrements it here.
                if segment > 0 {
                    bytes[ip + 7] -= 1;
                }
                // PSP (4.16.1): the last segment is now the destination.
                if flavors.psp && bytes[srh + 3] == 0 {
                    end = pop(packet, srh, before, end)?;
                }
                if let Srv6Behaviour::EndX {
                    egress, next_hop, ..
                } = sid.behaviour
                {
                    // What follows the packet in the frame (padding) is not sent on.
                    let _ = packet.truncate(end);
                    return Ok(Received::Forward {
                        via: Some((egress, next_hop)),
                    });
                }
                match lookup(address(packet.bytes_mut(), ip + 24)) {
                    Some(next) => (index, sid) = next,
                    None => {
                        let _ = packet.truncate(end);
                        return Ok(Received::Forward { via: None });
                    }
                }
            }
            // End and End.X are taken above: every other behaviour unwraps.
            (_, Chain::Segments(srh, _)) => {
                return Err(segments_left_error(srh));
            }
            (Srv6Behaviour::EndDx2 { member }, Chain::Upper(ETHERNET_FRAME, at)) => {
                // S01 to S05: the outer headers go; the frame is the member's.
                if end < at + ETHERNET {
                    return Err(Rejected::Drop(DropReason::Srv6HeaderInvalid));
                }
                if !packet.truncate(end) || !packet.resize_front(at as isize) {
                    return Err(Rejected::Drop(DropReason::Srv6NoRoom));
                }
                packet.set_ingress(member);
                return Ok(Received::ToMember { member });
            }
            (behaviour, Chain::Upper(next, at)) if behaviour.takes(next) => {
                // The inner packet must lie inside the outer one.
                let inner = match bytes.get(at..) {
                    Some(inner) if next == IPV4 && inner.len() >= 20 && inner[0] >> 4 == 4 => inner,
                    Some(inner)
                        if next == IPV6 && inner.len() >= IPV6_HEADER && inner[0] >> 4 == 6 =>
                    {
                        inner
                    }
                    _ => return Err(Rejected::Drop(DropReason::Srv6HeaderInvalid)),
                };
                let (vrf, via) = match behaviour {
                    Srv6Behaviour::EndDt4 { vrf }
                    | Srv6Behaviour::EndDt6 { vrf }
                    | Srv6Behaviour::EndDt46 { vrf } => (vrf, None),
                    // Out to the adjacency, without a lookup: in the VRF of its
                    // interface.
                    Srv6Behaviour::EndDx6 { egress, next_hop } => {
                        (snapshot.vrf_of(egress), Some((egress, next_hop)))
                    }
                    Srv6Behaviour::EndDx4 { egress, next_hop } => {
                        let mut hop = [0; 16];
                        hop[..4].copy_from_slice(&next_hop);
                        (snapshot.vrf_of(egress), Some((egress, hop)))
                    }
                    // USD (4.16.3): End's inner packet is routed in the default
                    // VRF; End.X's goes to its next hop (an IPv6 one: an inner
                    // IPv4 packet is routed in the default VRF too).
                    Srv6Behaviour::End { .. } => (0, None),
                    Srv6Behaviour::EndDx2 { .. } => unreachable!("taken above"),
                    Srv6Behaviour::EndX {
                        egress, next_hop, ..
                    } if next == IPV6 => (snapshot.vrf_of(egress), Some((egress, next_hop))),
                    Srv6Behaviour::EndX { .. } => (0, None),
                };
                let target = snapshot
                    .vrf_snapshot(vrf)
                    .ok_or(Rejected::Drop(DropReason::Srv6VrfUnknown))?;
                // Not for the router: such a packet would reach the kernel of the
                // VRF its ingress interface is in, past that VRF's firewall. Nor
                // Neighbor Discovery: it would count as received on the outer
                // packet's link.
                let local = if next == IPV4 {
                    let mut d = [0; 4];
                    d.copy_from_slice(&inner[16..20]);
                    target.is_local_ipv4(crate::Ipv4Address::from_octets(d))
                } else {
                    target
                        .ipv6
                        .is_some_and(|fib| fib.is_local(address(inner, 24)))
                        || is_neighbor_discovery(inner)
                };
                if local {
                    return Err(Rejected::Drop(DropReason::Srv6ToRouter));
                }
                unwrap(packet, at, end)?;
                return Ok(Received::Unwrapped { vrf, via });
            }
            (_, Chain::Upper(_, at)) => {
                return Err(Rejected::Error(
                    DropReason::Srv6ParameterProblem,
                    PARAMETER_PROBLEM,
                    SR_UPPER_LAYER,
                    pointer(at),
                ));
            }
        }
    }
    Err(Rejected::Drop(DropReason::Srv6HeaderInvalid))
}

/// Whether the IPv6 packet `ip` (from its header) is Neighbor Discovery: ICMPv6
/// right after the header, of type 133 to 137 (RFC 4861).
fn is_neighbor_discovery(ip: &[u8]) -> bool {
    ip.get(6) == Some(&ICMPV6) && ip.get(IPV6_HEADER).is_some_and(|t| (133..=137).contains(t))
}

fn address(frame: &[u8], at: usize) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(&frame[at..at + 16]);
    out
}

/// The offset of `at` (in the frame) from the start of the IPv6 header, as an
/// ICMPv6 Parameter Problem points.
fn pointer(at: usize) -> u32 {
    u32::try_from(at - ETHERNET).unwrap_or(u32::MAX)
}

fn segments_left_error(srh: usize) -> Rejected {
    Rejected::Error(
        DropReason::Srv6ParameterProblem,
        PARAMETER_PROBLEM,
        ERRONEOUS_FIELD,
        pointer(srh + 3),
    )
}

/// Steps over the extension headers of the IPv6 packet `frame` (Ethernet, cut at
/// its Payload Length) to the first Segment Routing Header with segments left, or
/// to the upper-layer header.
fn walk(frame: &[u8]) -> Result<Chain, Rejected> {
    let invalid = Rejected::Drop(DropReason::Srv6HeaderInvalid);
    let mut next = frame[ETHERNET + 6];
    let mut named_at = ETHERNET + 6;
    let mut at = ETHERNET + IPV6_HEADER;
    for _ in 0..MAX_EXTENSION_HEADERS {
        match next {
            // RFC 8200 4.3: Hop-by-Hop Options only right after the IPv6 header.
            HOP_BY_HOP if at != ETHERNET + IPV6_HEADER => return Err(invalid),
            HOP_BY_HOP | DESTINATION_OPTIONS | ROUTING => {
                let header = frame.get(at..at + 8).ok_or(invalid)?;
                let len = (usize::from(header[1]) + 1) * 8;
                if at + len > frame.len() {
                    return Err(invalid);
                }
                if next == ROUTING && header[3] != 0 {
                    if header[2] == SEGMENT_ROUTING {
                        return Ok(Chain::Segments(at, named_at));
                    }
                    // RFC 8200 4.4: an unrecognized Routing Type with segments left.
                    return Err(Rejected::Error(
                        DropReason::Srv6ParameterProblem,
                        PARAMETER_PROBLEM,
                        ERRONEOUS_FIELD,
                        pointer(at + 2),
                    ));
                }
                next = header[0];
                named_at = at;
                at += len;
            }
            FRAGMENT => return Err(invalid),
            upper => return Ok(Chain::Upper(upper, at)),
        }
    }
    Err(invalid)
}

/// RFC 8754 4.3.1.1 S09 to S16 on the Segment Routing Header at `srh`, whose
/// Segments Left is not 0: checks it, decrements Segments Left and copies the
/// segment it now points at to the destination address.
fn next_segment(frame: &mut [u8], srh: usize) -> Result<(), Rejected> {
    let length = i32::from(frame[srh + 1]);
    let max_last_entry = length / 2 - 1;
    let left = frame[srh + 3];
    let last_entry = frame[srh + 4];
    if i32::from(last_entry) > max_last_entry || u16::from(left) > u16::from(last_entry) + 1 {
        return Err(segments_left_error(srh));
    }
    let left = left - 1;
    frame[srh + 3] = left;
    let segment = srh + 8 + 16 * usize::from(left);
    frame.copy_within(segment..segment + 16, ETHERNET + 24);
    Ok(())
}

/// Takes the outer IPv6 header and its extension headers (up to `inner`, the
/// offset of the inner packet) off `packet`, keeping its Ethernet addresses. What
/// follows the outer packet (`end`) goes.
fn unwrap<S: PacketSlot>(
    packet: &mut PacketLease<S>,
    inner: usize,
    end: usize,
) -> Result<(), Rejected> {
    if !packet.truncate(end) {
        return Err(Rejected::Drop(DropReason::Srv6NoRoom));
    }
    let bytes = packet.bytes_mut();
    let version = bytes.get(inner).map(|b| b >> 4);
    let ethertype = match version {
        Some(4) => IPV4_ETHERTYPE,
        Some(6) => IPV6_ETHERTYPE,
        _ => return Err(Rejected::Drop(DropReason::Srv6HeaderInvalid)),
    };
    let outer = inner - ETHERNET;
    bytes.copy_within(0..12, outer);
    bytes[outer + 12..outer + 14].copy_from_slice(&ethertype);
    if !packet.resize_front(outer as isize) {
        return Err(Rejected::Drop(DropReason::Srv6NoRoom));
    }
    Ok(())
}

/// Takes the Segment Routing Header at `srh` out of `packet` (RFC 8986 4.16.1
/// S14.2 to S14.4): the Next Header field at `before` takes its next header, the
/// Payload Length goes down by its length. What follows the outer packet (`end`)
/// goes. Returns the new end of the packet.
fn pop<S: PacketSlot>(
    packet: &mut PacketLease<S>,
    srh: usize,
    before: usize,
    end: usize,
) -> Result<usize, Rejected> {
    if !packet.truncate(end) {
        return Err(Rejected::Drop(DropReason::Srv6NoRoom));
    }
    let bytes = packet.bytes_mut();
    let len = (usize::from(bytes[srh + 1]) + 1) * 8;
    bytes[before] = bytes[srh];
    let ip = ETHERNET;
    let payload = u16::from_be_bytes([bytes[ip + 4], bytes[ip + 5]]);
    let payload =
        payload - u16::try_from(len).map_err(|_| Rejected::Drop(DropReason::Srv6HeaderInvalid))?;
    bytes[ip + 4..ip + 6].copy_from_slice(&payload.to_be_bytes());
    bytes.copy_within(0..srh, len);
    if !packet.resize_front(len as isize) {
        return Err(Rejected::Drop(DropReason::Srv6NoRoom));
    }
    Ok(end - len)
}

/// Segments one policy holds, at most.
const MAX_SEGMENTS: usize = 8;
/// The Hop Limit of the outer header (RFC 2473 section 6.3: the tunnel's own).
const OUTER_HOP_LIMIT: u8 = 64;

/// An SR policy (RFC 8986 section 5.1, H.Encaps): packets routed to `interface`
/// leave inside an outer IPv6 header from `source` to the first of `segments`,
/// with a Segment Routing Header that lists them. The outer packet is routed in
/// the default VRF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Srv6Policy {
    interface: IfId,
    source: [u8; 16],
    /// The first segment first.
    segments: Box<[[u8; 16]]>,
    reduced: bool,
}

impl Srv6Policy {
    /// With `reduced`, the first segment is left out of the Segment Routing Header
    /// (H.Encaps.Red, section 5.2). With one segment there is no Segment Routing
    /// Header either way (RFC 8754 section 4.1).
    pub fn new(
        interface: IfId,
        source: [u8; 16],
        segments: Vec<[u8; 16]>,
        reduced: bool,
    ) -> Result<Self, Srv6Error> {
        if segments.is_empty() || segments.len() > MAX_SEGMENTS {
            return Err(Srv6Error::SegmentCount);
        }
        // A global unicast source and segments: a link-local or multicast one names
        // no node across the SR domain.
        let global = |a: &[u8; 16]| {
            let a = std::net::Ipv6Addr::from(*a);
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_unicast_link_local())
        };
        if !global(&source) || !segments.iter().all(global) {
            return Err(Srv6Error::Address);
        }
        Ok(Self {
            interface,
            source,
            segments: segments.into(),
            reduced,
        })
    }

    /// The same policy on `interface`.
    #[must_use]
    pub fn on(mut self, interface: IfId) -> Self {
        self.interface = interface;
        self
    }

    /// The entries of the Segment Routing Header; 0 for none.
    fn listed(&self) -> usize {
        match self.segments.len() {
            1 => 0,
            n if self.reduced => n - 1,
            n => n,
        }
    }

    pub(crate) fn first_segment(&self) -> [u8; 16] {
        self.segments[0]
    }

    /// [`Self::overhead`], for an MTU.
    pub(crate) fn overhead_u16(&self) -> u16 {
        u16::try_from(self.overhead()).unwrap_or(u16::MAX)
    }

    /// The length of the outer headers.
    fn overhead(&self) -> usize {
        match self.listed() {
            0 => IPV6_HEADER,
            listed => IPV6_HEADER + 8 + 16 * listed,
        }
    }
}

/// Why [`transmit`] did not wrap a packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NotWrapped {
    Drop(DropReason),
    /// Longer than `mtu`, the most the policy carries: Packet Too Big or
    /// Fragmentation Needed for the inner packet.
    TooBig(u16),
}

/// The inner packet of an Ethernet `frame`: the Next Header for it, its length and
/// its traffic class (the IPv4 TOS byte, or the IPv6 Traffic Class).
fn inner(frame: &[u8]) -> Result<(u8, usize, u8), DropReason> {
    let ip = frame.get(ETHERNET..).unwrap_or_default();
    match frame.get(12..14) {
        Some(t) if t == IPV4_ETHERTYPE && ip.len() >= 20 && ip[0] >> 4 == 4 => {
            let len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            Ok((IPV4, len.min(ip.len()), ip[1]))
        }
        Some(t) if t == IPV6_ETHERTYPE && ip.len() >= IPV6_HEADER && ip[0] >> 4 == 6 => {
            let len = IPV6_HEADER + usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            Ok((IPV6, len.min(ip.len()), (ip[0] << 4) | (ip[1] >> 4)))
        }
        _ => Err(DropReason::Srv6HeaderInvalid),
    }
}

/// Where the outer packet of `policy` goes: the interface (in `outer`, the default
/// VRF), the next hop's MAC address, and the most the interface carries.
fn underlay<T: TraceSink>(
    policy: &Srv6Policy,
    outer: &crate::ForwardingSnapshot<'_>,
    trace: &mut T,
) -> Result<(IfId, MacAddress, MacAddress, u16), DropReason> {
    let fib = outer.ipv6.ok_or(DropReason::Srv6NoRoute)?;
    let (egress, next_hop) = fib
        .next_hop(policy.segments[0])
        .ok_or(DropReason::Srv6NoRoute)?;
    let session = crate::pppoe::of(outer.pppoe, egress).is_some();
    // Into a tunnel or another policy: not done.
    if outer.wraps_frames(egress) && !session {
        return Err(DropReason::Srv6NoRoute);
    }
    let interface = outer.interface(egress).ok_or(DropReason::InterfaceMiss)?;
    let Some(mac) = fib
        .neighbor(egress, next_hop)
        .or(session.then_some(MacAddress([0; 6])))
    else {
        trace.record(TraceEvent::Ipv6NeighborMissing {
            egress,
            target: next_hop,
        });
        return Err(DropReason::NeighborUnresolved);
    };
    trace.record(TraceEvent::Ipv6Routed { egress, next_hop });
    let mtu = outer.carried_mtu(egress, interface.mtu);
    Ok((egress, mac, interface.mac, mtu))
}

/// Writes the Ethernet header and the outer headers of `policy` into `out` (as
/// long as the Ethernet header and [`Srv6Policy::overhead`]).
fn write_headers(
    out: &mut [u8],
    policy: &Srv6Policy,
    (to, from): (MacAddress, MacAddress),
    (next, inner_len, class, flow): (u8, usize, u8, u32),
) {
    let listed = policy.listed();
    let payload = policy.overhead() - IPV6_HEADER + inner_len;
    out[0..6].copy_from_slice(&to.0);
    out[6..12].copy_from_slice(&from.0);
    out[12..14].copy_from_slice(&IPV6_ETHERTYPE);
    let ip = ETHERNET;
    let flow = flow & 0x000f_ffff;
    out[ip] = 0x60 | (class >> 4);
    out[ip + 1] = (class << 4) | (flow >> 16) as u8;
    out[ip + 2..ip + 4].copy_from_slice(&(flow as u16).to_be_bytes());
    out[ip + 4..ip + 6].copy_from_slice(&u16::try_from(payload).unwrap_or(u16::MAX).to_be_bytes());
    out[ip + 6] = if listed == 0 { next } else { ROUTING };
    out[ip + 7] = OUTER_HOP_LIMIT;
    out[ip + 8..ip + 24].copy_from_slice(&policy.source);
    out[ip + 24..ip + 40].copy_from_slice(&policy.segments[0]);
    if listed == 0 {
        return;
    }
    let srh = ip + IPV6_HEADER;
    let n = policy.segments.len();
    // RFC 8754 section 4.1: Segments Left n - 1; Last Entry n - 1, or n - 2 reduced.
    out[srh..srh + 8].copy_from_slice(&[
        next,
        u8::try_from(listed * 2).unwrap_or(u8::MAX),
        SEGMENT_ROUTING,
        u8::try_from(n - 1).unwrap_or(u8::MAX),
        u8::try_from(listed - 1).unwrap_or(u8::MAX),
        0,
        0,
        0,
    ]);
    // Segment List[0] is the last segment.
    for (entry, segment) in policy.segments.iter().rev().take(listed).enumerate() {
        let at = srh + 8 + 16 * entry;
        out[at..at + 16].copy_from_slice(segment);
    }
}

/// The flow label of the outer header: a hash of the inner packet's flow, never 0
/// (RFC 6437 section 3, RFC 8754 section 5.5).
fn flow_label(frame: &[u8]) -> u32 {
    match crate::overlay::flow_hash(frame) & 0x000f_ffff {
        0 => 1,
        label => label,
    }
}

/// H.Encaps (RFC 8986 section 5.1) on the forwarded `packet`, already rewritten for
/// `policy`'s interface (its TTL or Hop Limit decremented): wraps it and returns the
/// interface to send it out of.
pub(crate) fn transmit<S: PacketSlot, T: TraceSink>(
    packet: &mut PacketLease<S>,
    policy: &Srv6Policy,
    outer: &crate::ForwardingSnapshot<'_>,
    trace: &mut T,
) -> Result<IfId, NotWrapped> {
    let (next, inner_len, class) = inner(packet.bytes_mut()).map_err(NotWrapped::Drop)?;
    let (egress, to, from, mtu) = underlay(policy, outer, trace).map_err(NotWrapped::Drop)?;
    let overhead = policy.overhead();
    if overhead + inner_len > usize::from(mtu) {
        let carried = usize::from(mtu).saturating_sub(overhead);
        return Err(NotWrapped::TooBig(u16::try_from(carried).unwrap_or(0)));
    }
    let flow = flow_label(packet.bytes_mut());
    // What follows the inner packet in the frame (padding) is not carried.
    let _ = packet.truncate(ETHERNET + inner_len);
    if !packet.resize_front(-(overhead as isize)) {
        return Err(NotWrapped::Drop(DropReason::Srv6NoRoom));
    }
    let bytes = packet.bytes_mut();
    write_headers(
        &mut bytes[..ETHERNET + overhead],
        policy,
        (to, from),
        (next, inner_len, class, flow),
    );
    Ok(egress)
}

/// [`transmit`] for a generated `frame` (Ethernet) to `policy`'s interface: the
/// interface to send it out of and the wrapped frame. Cold path.
pub(crate) fn wrap(
    policy: &Srv6Policy,
    outer: &crate::ForwardingSnapshot<'_>,
    frame: &[u8],
) -> Result<(IfId, Vec<u8>), crate::TunnelOriginError> {
    use crate::TunnelOriginError::{Dropped, TooBig};
    let (next, inner_len, class) = inner(frame).map_err(Dropped)?;
    let (egress, to, from, mtu) = underlay(policy, outer, &mut crate::NoTrace).map_err(Dropped)?;
    let overhead = policy.overhead();
    if overhead + inner_len > usize::from(mtu) {
        let carried = usize::from(mtu).saturating_sub(overhead);
        return Err(TooBig {
            mtu: u16::try_from(carried).unwrap_or(0),
        });
    }
    let mut out = vec![0; ETHERNET + overhead];
    write_headers(
        &mut out,
        policy,
        (to, from),
        (next, inner_len, class, flow_label(frame)),
    );
    out.extend_from_slice(&frame[ETHERNET..ETHERNET + inner_len]);
    Ok((egress, out))
}

#[cfg(test)]
mod csid_tests {
    use super::Srv6Csid;

    fn v6(text: &str) -> [u8; 16] {
        text.parse::<std::net::Ipv6Addr>().unwrap().octets()
    }

    /// RFC 9800 section 4.1 with a 32-bit block and 16-bit CSIDs (the "uSID"
    /// example of its section 4.1.1): fc00:0 is the block.
    #[test]
    fn the_next_csid_is_shifted_in_after_the_block() {
        let csid = Srv6Csid {
            block: 32,
            csid: 16,
        };
        assert_eq!(csid.next(v6("fc00:0:1:2:3::")), Some(v6("fc00:0:2:3::")));
        assert_eq!(csid.next(v6("fc00:0:2:3::")), Some(v6("fc00:0:3::")));
        // The last CSID: no argument, the SRH is read.
        assert_eq!(csid.next(v6("fc00:0:3::")), None);
        // Every bit of the argument moves, to the last.
        assert_eq!(
            csid.next(v6("fc00:0:1:2:3:4:5:6")),
            Some(v6("fc00:0:2:3:4:5:6:0"))
        );
        // Other structures: a 48-bit block and 16-bit CSIDs; a 16-bit block and
        // 32-bit CSIDs.
        let csid = Srv6Csid {
            block: 48,
            csid: 16,
        };
        assert_eq!(
            csid.next(v6("2001:db8:0:a:b::")),
            Some(v6("2001:db8:0:b::"))
        );
        let csid = Srv6Csid {
            block: 16,
            csid: 32,
        };
        assert_eq!(csid.next(v6("fc00:1:1:2:2::")), Some(v6("fc00:2:2::")));
    }
}
