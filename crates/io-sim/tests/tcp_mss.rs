//! Lowering the MSS of TCP connections opened through an interface: in both
//! directions, for IPv4 and IPv6, through a PPPoE session and a plain port, and
//! for what goes to the router's own host.

use ruster_core::{
    forward_batch_with_control, internet_checksum, ipv4_header_checksum, ControlQueue,
    ForwardingSnapshot, IfId, Interface, Ipv4Address, Ipv6Fib, Ipv6Local, Ipv6Neighbor, Ipv6Route,
    LocalIpv4Binding, MacAddress, MonotonicMillis, Neighbor, NoTrace, PacketIo, PppoeSession,
    Route, Services, TcpMssClamp, TcpMssLimit,
};
use ruster_io_sim::SimIo;

const LAN: IfId = IfId(0);
const WAN: IfId = IfId(1);
const PPP: IfId = IfId(2);
const LAN_MAC: MacAddress = MacAddress([2, 0, 0, 0, 0, 1]);
const WAN_MAC: MacAddress = MacAddress([2, 0, 0, 0, 0, 2]);
const PPP_MAC: MacAddress = MacAddress([2, 0, 0, 0, 0, 3]);
const HOST_MAC: MacAddress = MacAddress([2, 0, 0, 0, 0, 0x10]);
const AC_MAC: MacAddress = MacAddress([2, 0, 0, 0, 0, 0xac]);
const HOST: [u8; 4] = [192, 168, 0, 10];
const ROUTER: [u8; 4] = [192, 168, 0, 1];
const REMOTE: [u8; 4] = [203, 0, 113, 7];
const ON_WAN: [u8; 4] = [198, 51, 100, 7];
const ROUTER6: &str = "2001:db8:1::1";
const HOST6: &str = "2001:db8:1::10";
const REMOTE6: &str = "2001:db8:9::1";
const SESSION: u16 = 0x1234;
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

fn ip6(text: &str) -> [u8; 16] {
    text.parse::<std::net::Ipv6Addr>().unwrap().octets()
}

/// A TCP segment with an MSS option, its checksum over `pseudo` filled in.
fn segment(flags: u8, mss: u16, pseudo: &[u8]) -> Vec<u8> {
    let mut tcp = vec![0_u8; 24];
    tcp[0..2].copy_from_slice(&40_000_u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443_u16.to_be_bytes());
    tcp[12] = 6 << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65_535_u16.to_be_bytes());
    tcp[20..22].copy_from_slice(&[2, 4]);
    tcp[22..24].copy_from_slice(&mss.to_be_bytes());
    let mut all = pseudo.to_vec();
    all.extend_from_slice(&tcp);
    let sum = internet_checksum(&all);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    tcp
}

fn ipv4(
    dst_mac: MacAddress,
    source: [u8; 4],
    destination: [u8; 4],
    flags: u8,
    mss: u16,
) -> Vec<u8> {
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.extend_from_slice(&[0, 6, 0, 24]);
    let mut frame = vec![0_u8; 34];
    frame[0..6].copy_from_slice(&dst_mac.0);
    frame[6..12].copy_from_slice(&HOST_MAC.0);
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&44_u16.to_be_bytes());
    frame[20] = 0x40;
    frame[22] = 64;
    frame[23] = 6;
    frame[26..30].copy_from_slice(&source);
    frame[30..34].copy_from_slice(&destination);
    let checksum = ipv4_header_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&segment(flags, mss, &pseudo));
    frame
}

fn ipv6(dst_mac: MacAddress, source: &str, destination: &str, flags: u8, mss: u16) -> Vec<u8> {
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&ip6(source));
    pseudo.extend_from_slice(&ip6(destination));
    pseudo.extend_from_slice(&[0, 0, 0, 24, 0, 0, 0, 6]);
    let mut frame = Vec::new();
    frame.extend_from_slice(&dst_mac.0);
    frame.extend_from_slice(&HOST_MAC.0);
    frame.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 24, 6, 64]);
    frame.extend_from_slice(&ip6(source));
    frame.extend_from_slice(&ip6(destination));
    frame.extend_from_slice(&segment(flags, mss, &pseudo));
    frame
}

/// The MSS of the TCP segment in the IP packet `ip`, after checking that the
/// segment's checksum is right.
fn mss_of(ip: &[u8]) -> u16 {
    let (tcp, mut pseudo) = if ip[0] >> 4 == 4 {
        (20, ip[12..20].to_vec())
    } else {
        (40, ip[8..40].to_vec())
    };
    let length = u16::try_from(ip.len() - tcp).unwrap();
    if tcp == 20 {
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&length.to_be_bytes());
    } else {
        pseudo.extend_from_slice(&u32::from(length).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
    }
    pseudo.extend_from_slice(&ip[tcp..]);
    assert_eq!(internet_checksum(&pseudo), 0, "the TCP checksum");
    assert_eq!(ip[tcp + 20..tcp + 22], [2, 4]);
    u16::from_be_bytes([ip[tcp + 22], ip[tcp + 23]])
}

/// `inner` (an Ethernet frame) in the session, from the access concentrator.
fn in_session(inner: &[u8], protocol: [u8; 2]) -> Vec<u8> {
    let payload = &inner[14..];
    let mut frame = Vec::new();
    frame.extend_from_slice(&WAN_MAC.0);
    frame.extend_from_slice(&AC_MAC.0);
    frame.extend_from_slice(&[0x88, 0x64, 0x11, 0x00]);
    frame.extend_from_slice(&SESSION.to_be_bytes());
    frame.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
    frame.extend_from_slice(&protocol);
    frame.extend_from_slice(payload);
    frame
}

struct Tables {
    interfaces: [Interface; 3],
    routes: [Route; 3],
    neighbors: [Neighbor; 2],
    bindings: [LocalIpv4Binding; 1],
    ipv6: Ipv6Fib,
    sessions: [PppoeSession; 1],
}

/// A LAN and a PPPoE session on the WAN port, which is the default route. The
/// session's interface has `ppp_mtu`; the port below it has `wan_mtu`.
fn tables(ppp_mtu: u16, wan_mtu: u16) -> Tables {
    let a = Ipv4Address::from_octets;
    Tables {
        interfaces: [
            (LAN, LAN_MAC, 1500),
            (WAN, WAN_MAC, wan_mtu),
            (PPP, PPP_MAC, ppp_mtu),
        ]
        .map(|(id, mac, mtu)| Interface { id, mac, mtu }),
        routes: [
            Route::new(a([192, 168, 0, 0]), 24, LAN, None).unwrap(),
            Route::new(a([0, 0, 0, 0]), 0, PPP, None).unwrap(),
            // Hosts on the WAN port itself, outside the session.
            Route::new(a([198, 51, 100, 0]), 24, WAN, None).unwrap(),
        ],
        neighbors: [
            Neighbor {
                interface: LAN,
                target: a(HOST),
                mac: HOST_MAC,
            },
            Neighbor {
                interface: WAN,
                target: a(ON_WAN),
                mac: AC_MAC,
            },
        ],
        bindings: [LocalIpv4Binding {
            interface: LAN,
            address: a(ROUTER),
        }],
        ipv6: Ipv6Fib::new(
            vec![
                Ipv6Route::new(ip6("2001:db8:1::"), 64, LAN, None).unwrap(),
                Ipv6Route::new(ip6("::"), 0, PPP, None).unwrap(),
            ],
            vec![Ipv6Neighbor {
                interface: LAN,
                target: ip6(HOST6),
                mac: HOST_MAC,
            }],
            vec![Ipv6Local {
                interface: LAN,
                address: ip6(ROUTER6),
            }],
        )
        .unwrap(),
        sessions: [PppoeSession {
            interface: PPP,
            parent: WAN,
            session: SESSION,
            peer: AC_MAC,
        }],
    }
}

/// A frame that left, and the interface it left through.
type Sent = (IfId, Vec<u8>);

/// What leaves (the interface and the frame) and what went to the router's host.
fn run(
    tables: &Tables,
    clamps: &[TcpMssClamp],
    ingress: IfId,
    frame: Vec<u8>,
) -> (Option<Sent>, Vec<Vec<u8>>) {
    let snapshot = ForwardingSnapshot::new(
        &tables.routes,
        &tables.interfaces,
        &tables.neighbors,
        &tables.bindings,
    )
    .unwrap()
    .with_ipv6(&tables.ipv6)
    .with_pppoe(&tables.sessions)
    .with_tcp_mss(clamps)
    .with_local_to_control(true)
    .with_now(MonotonicMillis(1));
    let mut io = SimIo::new();
    io.inject(ingress, frame);
    let batch = io.receive(1).unwrap();
    let mut control = ControlQueue::new(4);
    forward_batch_with_control(
        batch,
        &snapshot,
        &mut control,
        Services::default(),
        &mut NoTrace,
    );
    let local = control
        .frames()
        .iter()
        .map(|frame| frame.bytes().to_vec())
        .collect();
    (io.pop_tx().map(|tx| (tx.egress, tx.bytes)), local)
}

fn sent(tables: &Tables, clamps: &[TcpMssClamp], ingress: IfId, frame: Vec<u8>) -> (IfId, Vec<u8>) {
    run(tables, clamps, ingress, frame).0.expect("sent")
}

const AUTO: [TcpMssClamp; 1] = [TcpMssClamp {
    interface: PPP,
    limit: TcpMssLimit::Auto,
}];

#[test]
fn a_session_s_interface_lowers_the_mss_both_ways_for_ipv4_and_ipv6() {
    let tables = tables(1492, 1500);
    // Out: the SYN leaves in the session (22 octets before the IP packet).
    let syn = ipv4(LAN_MAC, HOST, REMOTE, SYN, 1460);
    let (egress, frame) = sent(&tables, &AUTO, LAN, syn);
    assert_eq!(egress, WAN);
    assert_eq!(mss_of(&frame[22..]), 1452);
    // In: the SYN-ACK from the session reaches the LAN host.
    let syn_ack = ipv4(PPP_MAC, REMOTE, HOST, SYN | ACK, 1460);
    let (egress, frame) = sent(&tables, &AUTO, WAN, in_session(&syn_ack, [0x00, 0x21]));
    assert_eq!(egress, LAN);
    assert_eq!(mss_of(&frame[14..]), 1452);

    let syn = ipv6(LAN_MAC, HOST6, REMOTE6, SYN, 1440);
    let (egress, frame) = sent(&tables, &AUTO, LAN, syn);
    assert_eq!(egress, WAN);
    assert_eq!(mss_of(&frame[22..]), 1432);
    let syn_ack = ipv6(PPP_MAC, REMOTE6, HOST6, SYN | ACK, 1440);
    let (egress, frame) = sent(&tables, &AUTO, WAN, in_session(&syn_ack, [0x00, 0x57]));
    assert_eq!(egress, LAN);
    assert_eq!(mss_of(&frame[14..]), 1432);
}

#[test]
fn auto_follows_what_the_link_below_the_session_carries() {
    // The port carries 1400, so the session carries 1392 whatever its own MTU.
    let tables = tables(1492, 1400);
    let (_, frame) = sent(&tables, &AUTO, LAN, ipv4(LAN_MAC, HOST, REMOTE, SYN, 1460));
    assert_eq!(mss_of(&frame[22..]), 1352);
    let (_, frame) = sent(
        &tables,
        &AUTO,
        LAN,
        ipv6(LAN_MAC, HOST6, REMOTE6, SYN, 1440),
    );
    assert_eq!(mss_of(&frame[22..]), 1332);
}

#[test]
fn nothing_changes_without_a_limit_or_below_it_or_after_the_opening() {
    let tables = tables(1492, 1500);
    // No interface lowers anything.
    let (_, frame) = sent(&tables, &[], LAN, ipv4(LAN_MAC, HOST, REMOTE, SYN, 1460));
    assert_eq!(mss_of(&frame[22..]), 1460);
    // Already below the limit: never raised.
    let (_, frame) = sent(&tables, &AUTO, LAN, ipv4(LAN_MAC, HOST, REMOTE, SYN, 1200));
    assert_eq!(mss_of(&frame[22..]), 1200);
    // Not a segment that opens a connection.
    let (_, frame) = sent(&tables, &AUTO, LAN, ipv4(LAN_MAC, HOST, REMOTE, ACK, 1460));
    assert_eq!(mss_of(&frame[22..]), 1460);
}

#[test]
fn a_number_is_the_ipv4_mss_and_twenty_less_for_ipv6_and_the_lower_limit_wins() {
    let tables = tables(1492, 1500);
    let lan = TcpMssClamp {
        interface: LAN,
        limit: TcpMssLimit::Fixed(1300),
    };
    // On the ingress interface alone.
    let (_, frame) = sent(&tables, &[lan], LAN, ipv4(LAN_MAC, HOST, REMOTE, SYN, 1460));
    assert_eq!(mss_of(&frame[22..]), 1300);
    let (_, frame) = sent(
        &tables,
        &[lan],
        LAN,
        ipv6(LAN_MAC, HOST6, REMOTE6, SYN, 1440),
    );
    assert_eq!(mss_of(&frame[22..]), 1280);
    // With the session's own limit: the lower of the two, whichever side it is on.
    let both = [lan, AUTO[0]];
    let (_, frame) = sent(&tables, &both, LAN, ipv4(LAN_MAC, HOST, REMOTE, SYN, 1460));
    assert_eq!(mss_of(&frame[22..]), 1300);
    let high = [
        TcpMssClamp {
            interface: LAN,
            limit: TcpMssLimit::Fixed(1456),
        },
        AUTO[0],
    ];
    let (_, frame) = sent(&tables, &high, LAN, ipv4(LAN_MAC, HOST, REMOTE, SYN, 1460));
    assert_eq!(mss_of(&frame[22..]), 1452);
}

#[test]
fn a_connection_to_the_router_itself_gets_the_limit_of_where_it_came_in() {
    let tables = tables(1492, 1500);
    let syn = ipv4(PPP_MAC, REMOTE, ROUTER, SYN, 1460);
    let (tx, local) = run(&tables, &AUTO, WAN, in_session(&syn, [0x00, 0x21]));
    assert!(tx.is_none());
    assert_eq!(local.len(), 1);
    assert_eq!(mss_of(&local[0][14..]), 1452);
    let syn = ipv6(PPP_MAC, REMOTE6, ROUTER6, SYN, 1440);
    let (tx, local) = run(&tables, &AUTO, WAN, in_session(&syn, [0x00, 0x57]));
    assert!(tx.is_none());
    assert_eq!(local.len(), 1);
    assert_eq!(mss_of(&local[0][14..]), 1432);
    // From the LAN, which has no limit, it is as it was sent.
    let syn = ipv4(LAN_MAC, HOST, ROUTER, SYN, 1460);
    let (_, local) = run(&tables, &AUTO, LAN, syn);
    assert_eq!(mss_of(&local[0][14..]), 1460);
}

/// Between two plain ports, where most packets take the short way through the
/// forwarding: a segment that opens a connection is still lowered, and the rest
/// leave as they are.
#[test]
fn a_plain_port_s_number_is_applied_between_plain_ports() {
    let tables = tables(1492, 1500);
    let lan = [TcpMssClamp {
        interface: LAN,
        limit: TcpMssLimit::Fixed(1300),
    }];
    let (egress, frame) = sent(&tables, &lan, LAN, ipv4(LAN_MAC, HOST, ON_WAN, SYN, 1460));
    assert_eq!(egress, WAN);
    assert_eq!(frame[12..14], [0x08, 0x00], "not in the session");
    assert_eq!(mss_of(&frame[14..]), 1300);
    let (_, frame) = sent(&tables, &lan, LAN, ipv4(LAN_MAC, HOST, ON_WAN, ACK, 1460));
    assert_eq!(mss_of(&frame[14..]), 1460);
    let (_, frame) = sent(&tables, &[], LAN, ipv4(LAN_MAC, HOST, ON_WAN, SYN, 1460));
    assert_eq!(mss_of(&frame[14..]), 1460);
}
