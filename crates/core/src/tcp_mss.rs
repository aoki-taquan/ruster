//! Lowering the MSS option of TCP segments that open a connection.
//!
//! A link with a smaller MTU than its neighbours (PPPoE, a tunnel) loses full-size
//! segments when Path MTU Discovery fails. A router on the way can avoid that by
//! lowering the MSS the two ends announce to each other, so neither sends a segment
//! the link cannot carry.
//!
//! # Standards
//!
//! - RFC 4459 section 3.2: the router rewrites the MSS option of the segments
//!   that open a connection.
//! - RFC 9293 section 3.2: the option is kind 2, length 4, and is only sent in
//!   segments with SYN. Section 3.7.1: the MSS is the MTU less the fixed IP and
//!   TCP headers (40 octets with IPv4, 60 with IPv6).
//! - RFC 1624 section 3: the TCP checksum is updated for the changed octets, not
//!   computed again.
//!
//! Deviations:
//!
//! - RFC 9293 does not let a router change a segment's options; only RFC 4459
//!   describes it.
//! - The checksum is not verified first. A segment whose checksum was wrong stays
//!   wrong.
//! - A segment without the option is left alone, though its sender then assumes
//!   536 (IPv4) or 1220 (IPv6) and its peer may still send more than the link
//!   carries.

use crate::checksum::rfc1624_update;
use crate::{ForwardingSnapshot, IfId};

const ETHERNET_HEADER: usize = 14;
const ETHERTYPE_IPV4: [u8; 2] = [0x08, 0x00];
const ETHERTYPE_IPV6: [u8; 2] = [0x86, 0xdd];
const IPV6_HEADER: usize = 40;
const TCP: u8 = 6;
const TCP_HEADER: usize = 20;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const OPTION_END: u8 = 0;
const OPTION_NOP: u8 = 1;
const OPTION_MSS: u8 = 2;

/// The octets of the IPv4 and TCP headers without options: what "auto" takes off
/// the MTU for IPv4.
pub const TCP_MSS_IPV4_OVERHEAD: u16 = 40;
/// The same for IPv6.
pub const TCP_MSS_IPV6_OVERHEAD: u16 = 60;

/// What an interface lowers the MSS to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpMssLimit {
    /// What the interface carries, less the IP and TCP headers.
    Auto,
    /// This for IPv4, and 20 less for IPv6 (its header is 20 octets longer), but
    /// no more than [`TcpMssLimit::Auto`] gives.
    Fixed(u16),
}

impl TcpMssLimit {
    /// The largest MSS for IPv4 and for IPv6 on an interface that carries IP
    /// packets of `mtu` octets.
    #[must_use]
    pub fn for_mtu(self, mtu: u16) -> (u16, u16) {
        let carried = (
            mtu.saturating_sub(TCP_MSS_IPV4_OVERHEAD).max(1),
            mtu.saturating_sub(TCP_MSS_IPV6_OVERHEAD).max(1),
        );
        match self {
            Self::Auto => carried,
            // What the interface carries may be less than when the number was
            // written (a session's MTU comes from its peer).
            Self::Fixed(mss) => (
                mss.max(1).min(carried.0),
                mss.saturating_sub(TCP_MSS_IPV6_OVERHEAD - TCP_MSS_IPV4_OVERHEAD)
                    .max(1)
                    .min(carried.1),
            ),
        }
    }
}

/// An interface whose TCP connections get their MSS lowered, in both directions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpMssClamp {
    pub interface: IfId,
    pub limit: TcpMssLimit,
}

/// The limit of `interface`, if it has one.
#[must_use]
pub(crate) fn of(clamps: &[TcpMssClamp], interface: IfId) -> Option<TcpMssLimit> {
    clamps
        .iter()
        .find(|clamp| clamp.interface == interface)
        .map(|clamp| clamp.limit)
}

/// Lowers the MSS of `frame`, which came in on `ingress` and leaves through
/// `egress` (`None`: it goes to the router's own host), to the lower of the two
/// interfaces' limits. `outer` is the batch's snapshot. The frame is the IP packet
/// behind an Ethernet header, as it is before a tunnel or a session wraps it.
#[inline]
pub(crate) fn apply(
    outer: &ForwardingSnapshot<'_>,
    frame: &mut [u8],
    ingress: IfId,
    egress: Option<IfId>,
) {
    if !outer.tcp_mss.is_empty() {
        lower(outer, frame, ingress, egress);
    }
}

fn lower(outer: &ForwardingSnapshot<'_>, frame: &mut [u8], ingress: IfId, egress: Option<IfId>) {
    let Some((v6, tcp, options_end)) = opening_segment(frame) else {
        return;
    };
    let limit = [Some(ingress), egress]
        .into_iter()
        .flatten()
        .filter_map(|interface| {
            let limit = of(outer.tcp_mss, interface)?;
            // What the interface carries: less than its own MTU when the link
            // below a tunnel or a session is smaller.
            let mtu = outer.interface(interface)?.mtu;
            let (ipv4, ipv6) = limit.for_mtu(outer.carried_mtu(interface, mtu));
            Some(if v6 { ipv6 } else { ipv4 })
        })
        .min();
    if let Some(limit) = limit {
        clamp_at(frame, tcp, options_end, limit);
    }
}

/// Where the TCP header of the Ethernet frame starts and ends, when the frame is
/// an IPv4 or IPv6 packet (not a later fragment) with a SYN and no RST. The
/// boolean says IPv6.
#[must_use]
pub(crate) fn opening_segment(frame: &[u8]) -> Option<(bool, usize, usize)> {
    let ip = ETHERNET_HEADER;
    let ethertype = frame.get(12..14)?;
    let (v6, tcp, end) = if ethertype == ETHERTYPE_IPV4 {
        let header = frame.get(ip..ip + 20)?;
        let ihl = usize::from(header[0] & 0x0f) * 4;
        if header[0] >> 4 != 4 || ihl < 20 || header[9] != TCP {
            return None;
        }
        // Only the first fragment has the TCP header.
        if u16::from_be_bytes([header[6], header[7]]) & 0x1fff != 0 {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([header[2], header[3]]));
        (false, ip + ihl, ip + total)
    } else if ethertype == ETHERTYPE_IPV6 {
        let header = frame.get(ip..ip + IPV6_HEADER)?;
        let payload = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let (next, at) = ipv6_upper_layer(frame)?;
        if next != TCP {
            return None;
        }
        (true, at, ip + IPV6_HEADER + payload)
    } else {
        return None;
    };
    let end = end.min(frame.len());
    let header = frame.get(tcp..tcp + TCP_HEADER)?;
    if header[13] & (SYN | RST) != SYN {
        return None;
    }
    let options_end = tcp + usize::from(header[12] >> 4) * 4;
    if options_end < tcp + TCP_HEADER || options_end > end {
        return None;
    }
    Some((v6, tcp, options_end))
}

/// The upper-layer header of the IPv6 packet in `frame`: its type and where it
/// starts, past at most eight Hop-by-Hop, Routing, Destination Options and
/// (first-fragment) Fragment headers.
fn ipv6_upper_layer(frame: &[u8]) -> Option<(u8, usize)> {
    let ip = ETHERNET_HEADER;
    let mut next = *frame.get(ip + 6)?;
    let mut at = ip + IPV6_HEADER;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let header = frame.get(at..at + 2)?;
                next = header[0];
                at += (usize::from(header[1]) + 1) * 8;
            }
            44 => {
                let header = frame.get(at..at + 8)?;
                if u16::from_be_bytes([header[2], header[3]]) >> 3 != 0 {
                    return None;
                }
                next = header[0];
                at += 8;
            }
            _ => return Some((next, at)),
        }
    }
    None
}

/// Lowers every MSS option above `limit` in the TCP header at `tcp..options_end`
/// of `frame` (as [`opening_segment`] gave them) and updates the TCP checksum.
/// Returns whether the frame changed. An MSS is never raised, and a header
/// whose options cannot be read is left as it is from there on.
fn clamp_at(frame: &mut [u8], tcp: usize, options_end: usize, limit: u16) -> bool {
    let mut at = tcp + TCP_HEADER;
    let mut changed = false;
    while at < options_end {
        match frame[at] {
            OPTION_END => break,
            OPTION_NOP => at += 1,
            kind => {
                let Some(&length) = frame.get(at + 1).filter(|_| at + 1 < options_end) else {
                    break;
                };
                let length = usize::from(length);
                if length < 2 || at + length > options_end {
                    break;
                }
                if kind == OPTION_MSS {
                    if length != 4 {
                        break;
                    }
                    let mss = u16::from_be_bytes([frame[at + 2], frame[at + 3]]);
                    if mss > limit {
                        write_checked(frame, tcp, at + 2, limit.to_be_bytes());
                        changed = true;
                    }
                }
                at += length;
            }
        }
    }
    changed
}

/// Lowers the MSS of the frame when it opens a TCP connection: to `ipv4` in an
/// IPv4 packet, to `ipv6` in an IPv6 packet. Returns whether the frame changed.
pub fn clamp_tcp_mss(frame: &mut [u8], ipv4: u16, ipv6: u16) -> bool {
    let Some((v6, tcp, options_end)) = opening_segment(frame) else {
        return false;
    };
    clamp_at(frame, tcp, options_end, if v6 { ipv6 } else { ipv4 })
}

/// Writes the two octets at `at` and updates the TCP checksum of the header at
/// `tcp` for them. The octets may straddle two of the checksum's 16-bit words
/// (the words are counted from the start of the TCP header).
fn write_checked(frame: &mut [u8], tcp: usize, at: usize, new: [u8; 2]) {
    let mut checksum = u16::from_be_bytes([frame[tcp + 16], frame[tcp + 17]]);
    for (offset, octet) in new.into_iter().enumerate() {
        let position = at + offset;
        let word = tcp + ((position - tcp) & !1);
        let old = u16::from_be_bytes([frame[word], frame[word + 1]]);
        frame[position] = octet;
        let new = u16::from_be_bytes([frame[word], frame[word + 1]]);
        checksum = rfc1624_update(checksum, old, new);
    }
    frame[tcp + 16..tcp + 18].copy_from_slice(&checksum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::internet_checksum;

    const HOST: [u8; 4] = [192, 0, 2, 10];
    const PEER: [u8; 4] = [198, 51, 100, 7];

    /// An Ethernet frame with an IPv4 TCP segment: `flags`, then `options` (padded
    /// to four octets by the caller), then `payload`. The checksums are right.
    fn ipv4(flags: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let tcp_length = TCP_HEADER + options.len() + payload.len();
        let mut frame = vec![0; ETHERNET_HEADER];
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4);
        let mut ip = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, TCP, 0, 0];
        ip[2..4].copy_from_slice(&((20 + tcp_length) as u16).to_be_bytes());
        ip.extend_from_slice(&HOST);
        ip.extend_from_slice(&PEER);
        let sum = internet_checksum(&ip);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&tcp(flags, options, payload));
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&HOST);
        pseudo.extend_from_slice(&PEER);
        pseudo.extend_from_slice(&[0, TCP]);
        pseudo.extend_from_slice(&(tcp_length as u16).to_be_bytes());
        finish(&mut frame, ETHERNET_HEADER + 20, &pseudo);
        frame
    }

    /// The same with IPv6, and `extension` headers (already chained to TCP)
    /// between the IPv6 and the TCP header; `first` is the IPv6 next header.
    fn ipv6(first: u8, extension: &[u8], flags: u8, options: &[u8]) -> Vec<u8> {
        let tcp_length = TCP_HEADER + options.len();
        let mut frame = vec![0; ETHERNET_HEADER];
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV6);
        let mut ip = vec![0x60, 0, 0, 0, 0, 0, first, 64];
        ip[4..6].copy_from_slice(&((extension.len() + tcp_length) as u16).to_be_bytes());
        let source = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut destination = source;
        destination[15] = 2;
        ip.extend_from_slice(&source);
        ip.extend_from_slice(&destination);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(extension);
        let at = frame.len();
        frame.extend_from_slice(&tcp(flags, options, &[]));
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&(tcp_length as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, TCP]);
        finish(&mut frame, at, &pseudo);
        frame
    }

    fn tcp(flags: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut tcp = vec![0; TCP_HEADER];
        tcp[0..2].copy_from_slice(&40_000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = (((TCP_HEADER + options.len()) / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65_535u16.to_be_bytes());
        tcp.extend_from_slice(options);
        tcp.extend_from_slice(payload);
        tcp
    }

    /// Fills in the TCP checksum of the segment that starts at `at`.
    fn finish(frame: &mut [u8], at: usize, pseudo: &[u8]) {
        let sum = segment_sum(frame, at, pseudo);
        frame[at + 16..at + 18].copy_from_slice(&sum.to_be_bytes());
    }

    /// The Internet checksum over the pseudo header and the segment from `at`:
    /// zero when the segment's checksum is right.
    fn segment_sum(frame: &[u8], at: usize, pseudo: &[u8]) -> u16 {
        let mut all = pseudo.to_vec();
        all.extend_from_slice(&frame[at..]);
        internet_checksum(&all)
    }

    fn ipv4_sum(frame: &[u8]) -> u16 {
        let at = ETHERNET_HEADER + 20;
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&HOST);
        pseudo.extend_from_slice(&PEER);
        pseudo.extend_from_slice(&[0, TCP]);
        pseudo.extend_from_slice(&((frame.len() - at) as u16).to_be_bytes());
        segment_sum(frame, at, &pseudo)
    }

    fn mss(value: u16) -> [u8; 4] {
        let [high, low] = value.to_be_bytes();
        [OPTION_MSS, 4, high, low]
    }

    #[test]
    fn a_syn_s_mss_above_the_limit_is_lowered_and_the_checksum_follows() {
        for flags in [SYN, SYN | 0x10] {
            let mut frame = ipv4(flags, &mss(1460), &[]);
            let before = frame.clone();
            assert!(clamp_tcp_mss(&mut frame, 1414, 1394));
            let at = ETHERNET_HEADER + 20 + TCP_HEADER;
            assert_eq!(frame[at..at + 4], mss(1414));
            assert_eq!(ipv4_sum(&frame), 0);
            // Nothing else changed but the MSS and the checksum.
            let differ: Vec<usize> = (0..frame.len())
                .filter(|&i| frame[i] != before[i])
                .collect();
            assert!(differ
                .iter()
                .all(|i| [at + 2, at + 3, at - 4, at - 3].contains(i)));
        }
    }

    #[test]
    fn an_mss_at_or_below_the_limit_is_never_raised() {
        for value in [1414, 536, 1] {
            let mut frame = ipv4(SYN, &mss(value), &[]);
            let before = frame.clone();
            assert!(!clamp_tcp_mss(&mut frame, 1414, 1394));
            assert_eq!(frame, before);
        }
    }

    #[test]
    fn an_mss_behind_other_options_and_at_an_odd_offset_is_found() {
        // NOP, then MSS: its two octets lie in two different checksum words.
        let mut options = vec![OPTION_NOP];
        options.extend_from_slice(&mss(1460));
        // SACK permitted, then window scale, then the end.
        options.extend_from_slice(&[4, 2, 3, 3, 7, OPTION_END, 0]);
        let mut frame = ipv4(SYN, &options, &[]);
        assert!(clamp_tcp_mss(&mut frame, 1300, 1280));
        let at = ETHERNET_HEADER + 20 + TCP_HEADER + 1;
        assert_eq!(frame[at..at + 4], mss(1300));
        assert_eq!(ipv4_sum(&frame), 0);
    }

    #[test]
    fn every_mss_option_is_lowered() {
        let mut options = mss(1460).to_vec();
        options.extend_from_slice(&mss(9000));
        let mut frame = ipv4(SYN, &options, &[]);
        assert!(clamp_tcp_mss(&mut frame, 1400, 1380));
        let at = ETHERNET_HEADER + 20 + TCP_HEADER;
        assert_eq!(frame[at..at + 4], mss(1400));
        assert_eq!(frame[at + 4..at + 8], mss(1400));
        assert_eq!(ipv4_sum(&frame), 0);
    }

    #[test]
    fn segments_that_do_not_open_a_connection_are_left_alone() {
        // ACK alone, FIN, and a SYN with RST.
        for flags in [0x10, 0x11, SYN | RST] {
            let mut frame = ipv4(flags, &mss(1460), &[]);
            let before = frame.clone();
            assert!(!clamp_tcp_mss(&mut frame, 1000, 980));
            assert_eq!(frame, before);
        }
        // A SYN without the option.
        let mut frame = ipv4(SYN, &[], &[]);
        assert!(!clamp_tcp_mss(&mut frame, 1000, 980));
        // What looks like an option in the payload is not one.
        let mut frame = ipv4(SYN, &[], &mss(1460));
        let before = frame.clone();
        assert!(!clamp_tcp_mss(&mut frame, 1000, 980));
        assert_eq!(frame, before);
    }

    #[test]
    fn options_that_cannot_be_read_stop_the_search_without_a_change() {
        let cases: [&[u8]; 5] = [
            // An MSS option of the wrong length.
            &[OPTION_MSS, 3, 5, OPTION_END],
            // An option whose length is below two.
            &[8, 1, OPTION_MSS, 4, 5, 180, 0, 0],
            // An option that runs past the header.
            &[8, 10, OPTION_MSS, 4],
            // The end of the list before the MSS.
            &[OPTION_END, 0, 0, 0, OPTION_MSS, 4, 5, 180],
            // A kind with its length octet outside the header.
            &[OPTION_NOP, OPTION_NOP, OPTION_NOP, OPTION_MSS],
        ];
        for options in cases {
            let mut frame = ipv4(SYN, options, &[]);
            let before = frame.clone();
            assert!(!clamp_tcp_mss(&mut frame, 1000, 980), "{options:?}");
            assert_eq!(frame, before);
        }
    }

    #[test]
    fn headers_that_are_cut_short_or_wrong_are_left_alone() {
        let whole = ipv4(SYN, &mss(1460), &[]);
        for length in 0..whole.len() {
            let mut frame = whole[..length].to_vec();
            let before = frame.clone();
            assert!(!clamp_tcp_mss(&mut frame, 1000, 980), "{length}");
            assert_eq!(frame, before);
        }
        // The IPv4 total length ends before the options do.
        let mut frame = whole.clone();
        frame[ETHERNET_HEADER + 2..ETHERNET_HEADER + 4].copy_from_slice(&42u16.to_be_bytes());
        assert!(!clamp_tcp_mss(&mut frame, 1000, 980));
        // A data offset below five.
        let mut frame = whole.clone();
        frame[ETHERNET_HEADER + 20 + 12] = 4 << 4;
        assert!(!clamp_tcp_mss(&mut frame, 1000, 980));
        // A later fragment, UDP, ARP.
        let mut frame = whole.clone();
        frame[ETHERNET_HEADER + 7] = 1;
        assert!(!clamp_tcp_mss(&mut frame, 1000, 980));
        let mut frame = whole.clone();
        frame[ETHERNET_HEADER + 9] = 17;
        assert!(!clamp_tcp_mss(&mut frame, 1000, 980));
        let mut frame = whole;
        frame[12..14].copy_from_slice(&[0x08, 0x06]);
        assert!(!clamp_tcp_mss(&mut frame, 1000, 980));
    }

    #[test]
    fn a_first_fragment_and_ipv4_options_are_handled() {
        // More fragments, offset zero.
        let mut frame = ipv4(SYN, &mss(1460), &[]);
        frame[ETHERNET_HEADER + 6] = 0x20;
        assert!(clamp_tcp_mss(&mut frame, 1000, 980));
        assert_eq!(ipv4_sum(&frame), 0);
        // An IPv4 header with four octets of options.
        let plain = ipv4(SYN, &mss(1460), &[]);
        let mut frame = plain[..ETHERNET_HEADER + 20].to_vec();
        frame[ETHERNET_HEADER] = 0x46;
        let total = u16::from_be_bytes([plain[16], plain[17]]) + 4;
        frame[ETHERNET_HEADER + 2..ETHERNET_HEADER + 4].copy_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&[OPTION_NOP; 4]);
        frame.extend_from_slice(&plain[ETHERNET_HEADER + 20..]);
        assert!(clamp_tcp_mss(&mut frame, 1000, 980));
        let at = ETHERNET_HEADER + 24 + TCP_HEADER;
        assert_eq!(frame[at..at + 4], mss(1000));
    }

    #[test]
    fn ipv6_uses_its_own_limit_and_steps_over_extension_headers() {
        let sum = |frame: &[u8], at: usize| {
            let mut pseudo = frame[ETHERNET_HEADER + 8..ETHERNET_HEADER + 40].to_vec();
            pseudo.extend_from_slice(&((frame.len() - at) as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, TCP]);
            segment_sum(frame, at, &pseudo)
        };
        let mut frame = ipv6(TCP, &[], SYN, &mss(1440));
        assert!(clamp_tcp_mss(&mut frame, 1414, 1394));
        let at = ETHERNET_HEADER + IPV6_HEADER;
        assert_eq!(frame[at + 20..at + 24], mss(1394));
        assert_eq!(sum(&frame, at), 0);

        // A Destination Options header, then a first Fragment header.
        let mut extension = vec![44, 0, 1, 4, 0, 0, 0, 0];
        extension.extend_from_slice(&[TCP, 0, 0, 1, 0, 0, 0, 9]);
        let mut frame = ipv6(60, &extension, SYN, &mss(1440));
        assert!(clamp_tcp_mss(&mut frame, 1414, 1394));
        let at = ETHERNET_HEADER + IPV6_HEADER + 16;
        assert_eq!(frame[at + 20..at + 24], mss(1394));
        assert_eq!(sum(&frame, at), 0);

        // A later fragment has no TCP header.
        let mut frame = ipv6(44, &[TCP, 0, 0, 8, 0, 0, 0, 9], SYN, &mss(1440));
        assert!(!clamp_tcp_mss(&mut frame, 1414, 1394));
    }

    #[test]
    fn the_limits_follow_the_mtu_or_the_number() {
        assert_eq!(TcpMssLimit::Auto.for_mtu(1500), (1460, 1440));
        assert_eq!(TcpMssLimit::Auto.for_mtu(1454), (1414, 1394));
        assert_eq!(TcpMssLimit::Auto.for_mtu(1460), (1420, 1400));
        assert_eq!(TcpMssLimit::Fixed(1414).for_mtu(1500), (1414, 1394));
        assert_eq!(TcpMssLimit::Fixed(10).for_mtu(1500), (10, 1));
        assert_eq!(TcpMssLimit::Fixed(1452).for_mtu(1454), (1414, 1394));
        let clamps = [TcpMssClamp {
            interface: IfId(3),
            limit: TcpMssLimit::Auto,
        }];
        assert_eq!(of(&clamps, IfId(3)), Some(TcpMssLimit::Auto));
        assert_eq!(of(&clamps, IfId(4)), None);
    }
}
