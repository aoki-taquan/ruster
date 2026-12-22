//! SIDs (RFC 9595) of the skeleton's tables and notifications.
//!
//! All of them are in the experimental range 60000 to 99999. IANA has given
//! `ietf-interfaces` and `ietf-ip` ranges, but no per-item `.sid` files are published,
//! so the items used here are numbered locally for now. The source of truth is
//! `crates/proto/sid/ruster-fe.sid`; a test checks that it matches these constants.
//!
//! # Standards
//!
//! - RFC 9595: SIDs and the `.sid` file format.
//!
//! Deviations: items of standard modules use local numbers in the experimental range
//! until per-item `.sid` files are published.

pub const INTERFACE: u64 = 60010;
pub const INTERFACE_ENABLED: u64 = 60011;
pub const INTERFACE_PHYS_ADDRESS: u64 = 60012;
pub const INTERFACE_MTU: u64 = 60013;
/// `ietf-network-instance` (RFC 8529) `bind-ni-name`: the interface's VRF.
pub const INTERFACE_BIND_NI_NAME: u64 = 60014;
/// `ietf-if-extensions` `parent-interface`, of a VLAN sub-interface.
pub const INTERFACE_PARENT: u64 = 60015;
/// `ietf-if-vlan-encapsulation` `dot1q-vlan/outer-tag/vlan-id`.
pub const INTERFACE_VLAN_ID: u64 = 60016;
/// `ruster-if-tunnel` `tunnel/local-address`: the IPv6 address an IPv4 in IPv6
/// tunnel is sent from.
pub const INTERFACE_TUNNEL_LOCAL: u64 = 60017;
/// `ruster-if-tunnel` `tunnel/remote-address`: the tunnel's other end.
pub const INTERFACE_TUNNEL_REMOTE: u64 = 60018;
/// `ruster-if-pppoe`: the interface a PPPoE session runs on, its session ID and
/// its peer's (the access concentrator's) MAC address.
pub const INTERFACE_PPPOE_PARENT: u64 = 60090;
pub const INTERFACE_PPPOE_SESSION: u64 = 60091;
pub const INTERFACE_PPPOE_PEER: u64 = 60092;
/// `ruster-if-ip` `tcp-mss`: the MSS of the TCP connections opened through the
/// interface is lowered, to what the interface carries (`auto`, only as true) or to
/// a number (`limit`, for IPv4; 20 less for IPv6). One of the two at most.
pub const INTERFACE_TCP_MSS_AUTO: u64 = 60093;
pub const INTERFACE_TCP_MSS_LIMIT: u64 = 60094;

pub const ADDRESS: u64 = 60020;
pub const ADDRESS_PREFIX_LENGTH: u64 = 60021;

pub const ROUTE: u64 = 60030;
pub const ROUTE_NEXT_HOP: u64 = 60031;
pub const NEXT_HOP_INTERFACE: u64 = 60032;
pub const NEXT_HOP_ADDRESS: u64 = 60033;
pub const ROUTE_LOCAL: u64 = 60035;
pub const ROUTE_DISCARD: u64 = 60036;
pub const ROUTE_REJECT: u64 = 60037;
pub const ROUTE_LOOKUP_VRF: u64 = 60038;
/// `ruster-fib`: a route that is one of the router's SRv6 SIDs (RFC 8986 section
/// 4): its behaviour (`End`, `End.X`, `End.DX4`, `End.DX6`, `End.DT4`, `End.DT6`,
/// `End.DT46`), the VRF of End.DT4, End.DT6 and End.DT46, and the interface and next
/// hop of End.X, End.DX4 and End.DX6.
pub const ROUTE_SRV6_BEHAVIOUR: u64 = 60290;
pub const ROUTE_SRV6_VRF: u64 = 60291;
pub const ROUTE_SRV6_INTERFACE: u64 = 60292;
pub const ROUTE_SRV6_NEXT_HOP: u64 = 60293;
/// `ruster-fib`: a route whose packets are wrapped by an SR policy (RFC 8986
/// section 5.1): the outer source, the segments (the first first), and whether the
/// first is left out of the Segment Routing Header (H.Encaps.Red).
pub const ROUTE_SRV6_SOURCE: u64 = 60294;
pub const ROUTE_SRV6_SEGMENTS: u64 = 60295;
pub const ROUTE_SRV6_REDUCED: u64 = 60296;
/// The locator block length and the CSID length of a NEXT-CSID SID (RFC 9800).
pub const ROUTE_SRV6_CSID_BLOCK: u64 = 60297;
pub const ROUTE_SRV6_CSID_LENGTH: u64 = 60298;

pub const NEIGHBOR: u64 = 60040;
pub const NEIGHBOR_LINK_LAYER_ADDRESS: u64 = 60041;

/// `ietf-nat` instance of a VRF (`napt44`).
pub const NAT: u64 = 60060;
pub const NAT_INSIDE: u64 = 60061;
pub const NAT_OUTSIDE: u64 = 60062;
pub const NAT_EXTERNAL: u64 = 60063;
pub const NAT_FIRST_PORT: u64 = 60064;
pub const NAT_LAST_PORT: u64 = 60065;
/// `ietf-nat` `port-set-restrict/port-set`: a MAP-E port set (RFC 7597 section 5.1).
pub const NAT_PSID_OFFSET: u64 = 60066;
pub const NAT_PSID_LENGTH: u64 = 60067;
pub const NAT_PSID: u64 = 60068;
/// `ietf-nat` `policy/filtering-type` (RFC 4787 section 5).
pub const NAT_FILTERING: u64 = 60069;
/// Whether the IPv4 IDs of translated datagrams are rate limited (`ruster-nat`).
pub const NAT_IPV4_ID_RATE_LIMIT: u64 = 60160;
/// The per-host limits of the NAT (`ruster-nat`).
pub const NAT_PORTS_PER_HOST: u64 = 60161;
pub const NAT_STATE_PER_HOST: u64 = 60162;
/// One static mapping of the NAT (`ietf-nat` `mapping-entry`, `type` `static`).
pub const NAT_MAPPING: u64 = 60163;
pub const NAT_MAPPING_PROTOCOL: u64 = 60164;
pub const NAT_MAPPING_INTERNAL_ADDRESS: u64 = 60165;
pub const NAT_MAPPING_INTERNAL_PORT: u64 = 60166;
pub const NAT_MAPPING_EXTERNAL_PORT: u64 = 60167;

/// How the forward firewall of a VRF filters: its `filtering-type` and its outside
/// interfaces.
pub const FIREWALL_POLICY: u64 = 60140;
pub const FIREWALL_POLICY_FILTERING: u64 = 60141;
pub const FIREWALL_POLICY_OUTSIDE: u64 = 60142;
/// The FE's ICMP error rate limits.
pub const ICMP_ERRORS: u64 = 60150;
pub const ICMP_ERRORS_IPV4_INTERVAL: u64 = 60151;
pub const ICMP_ERRORS_IPV6_BURST: u64 = 60152;
pub const ICMP_ERRORS_IPV6_INTERVAL: u64 = 60153;
/// One forward firewall rule (`ietf-access-control-list` ace, `ruster-firewall`).
pub const FIREWALL_RULE: u64 = 60070;
pub const FIREWALL_INGRESS: u64 = 60071;
pub const FIREWALL_EGRESS: u64 = 60072;
pub const FIREWALL_SOURCE: u64 = 60073;
pub const FIREWALL_DESTINATION: u64 = 60074;
pub const FIREWALL_PROTOCOL: u64 = 60075;
pub const FIREWALL_SOURCE_PORT_LOW: u64 = 60076;
pub const FIREWALL_SOURCE_PORT_HIGH: u64 = 60077;
pub const FIREWALL_DESTINATION_PORT_LOW: u64 = 60078;
pub const FIREWALL_DESTINATION_PORT_HIGH: u64 = 60079;
pub const FIREWALL_ACTION: u64 = 60080;

/// One class of `ruster-punt`: what traffic to the router or to the control side it
/// matches, where it goes, and its rate limit.
pub const PUNT: u64 = 60170;
/// A fixed kind of traffic (`arp`, `nd`, `pppoe-discovery`, ...).
pub const PUNT_KIND: u64 = 60171;
/// Or an IP protocol, with a range of destination ports for TCP and UDP.
pub const PUNT_PROTOCOL: u64 = 60172;
pub const PUNT_FIRST_PORT: u64 = 60173;
pub const PUNT_LAST_PORT: u64 = 60174;
/// Only frames that came in on this interface.
pub const PUNT_INTERFACE: u64 = 60175;
/// The destination: a control process's socket name, the kernel, or nowhere.
pub const PUNT_CONTROL: u64 = 60176;
pub const PUNT_KERNEL: u64 = 60177;
pub const PUNT_DROP: u64 = 60178;
/// Or the TAP device of the interface it came in on (IS-IS and OSPF).
pub const PUNT_TAP: u64 = 60181;
/// Packets per second, and how many may go at once.
pub const PUNT_RATE: u64 = 60179;
pub const PUNT_BURST: u64 = 60180;

/// `ruster-source`: what a source (an outside daemon such as `ruster-pppoed`)
/// writes to confd, each value with its lifetime in seconds. A PPPoE session:
pub const SOURCE_PPPOE: u64 = 60190;
pub const SOURCE_PPPOE_SESSION: u64 = 60191;
pub const SOURCE_PPPOE_PEER: u64 = 60192;
pub const SOURCE_PPPOE_MTU: u64 = 60193;
pub const SOURCE_PPPOE_LIFETIME: u64 = 60194;
/// An IPv4 address with its prefix length.
pub const SOURCE_IPV4: u64 = 60200;
pub const SOURCE_IPV4_ADDRESS: u64 = 60201;
pub const SOURCE_IPV4_PREFIX_LENGTH: u64 = 60202;
pub const SOURCE_IPV4_LIFETIME: u64 = 60203;
/// A delegated IPv6 prefix (DHCPv6 IA_PD) with its preferred and valid lifetimes
/// as the delegating router gave them.
pub const SOURCE_PREFIX: u64 = 60210;
pub const SOURCE_PREFIX_PREFIX: u64 = 60211;
pub const SOURCE_PREFIX_PREFIX_LENGTH: u64 = 60212;
pub const SOURCE_PREFIX_PREFERRED: u64 = 60213;
pub const SOURCE_PREFIX_VALID: u64 = 60214;
pub const SOURCE_PREFIX_LIFETIME: u64 = 60215;
/// An IPv6 address with its prefix length (DHCPv6 IA_NA).
pub const SOURCE_IPV6: u64 = 60220;
pub const SOURCE_IPV6_ADDRESS: u64 = 60221;
pub const SOURCE_IPV6_PREFIX_LENGTH: u64 = 60222;
pub const SOURCE_IPV6_LIFETIME: u64 = 60223;
/// The DNS servers a source found (DHCP, DHCPv6, IPCP).
pub const SOURCE_DNS: u64 = 60230;
pub const SOURCE_DNS_ADDRESS: u64 = 60231;
pub const SOURCE_DNS_LIFETIME: u64 = 60232;

/// `ruster-bridge` (names after `ieee802-dot1q-bridge`): a bridge, its ageing time in
/// seconds and the most addresses it learns.
pub const BRIDGE: u64 = 60240;
pub const BRIDGE_AGING_TIME: u64 = 60241;
pub const BRIDGE_MAX_LEARNED: u64 = 60242;
/// A member of a bridge (`ieee802-dot1q-bridge` `bridge-port/bridge-name`), by interface.
pub const BRIDGE_PORT: u64 = 60250;
pub const BRIDGE_PORT_BRIDGE: u64 = 60251;
/// A static entry of a bridge's MAC address table (`filtering-database/filtering-entry`).
pub const BRIDGE_MAC: u64 = 60260;
pub const BRIDGE_MAC_PORT: u64 = 60261;
/// The remote VTEP of a static entry on a VXLAN member.
pub const BRIDGE_MAC_VTEP: u64 = 60262;
/// State (config false): an address a bridge learned, by bridge and address; the
/// member it is on and the remote VTEP behind a VXLAN member (the same members as
/// a static entry's). Only the FE writes it.
pub const BRIDGE_LEARNED: u64 = 60265;
pub const BRIDGE_LEARNED_PORT: u64 = 60266;
pub const BRIDGE_LEARNED_VTEP: u64 = 60267;
/// `ruster-if-tunnel`: an EtherIP interface (RFC 3378), by interface, its local and
/// remote addresses.
pub const ETHERIP: u64 = 60270;
pub const ETHERIP_LOCAL: u64 = 60271;
pub const ETHERIP_REMOTE: u64 = 60272;
/// `ruster-if-vxlan`: a VXLAN interface (RFC 7348), by interface, its VNI, local
/// address and remote VTEPs.
pub const VXLAN: u64 = 60280;
pub const VXLAN_VNI: u64 = 60281;
pub const VXLAN_LOCAL: u64 = 60282;
pub const VXLAN_REMOTE: u64 = 60283;
/// The UDP port VXLAN interfaces use (4789 when not given, RFC 7348 section 5).
pub const VXLAN_PORT: u64 = 60284;
/// The VRF a VXLAN interface's outer packets are in (the default VRF when not given).
pub const VXLAN_VRF: u64 = 60285;
/// `ruster-if-srv6-l2`: an interface whose frames travel over SRv6 (RFC 8986 H.Encaps.L2
/// and End.DX2), by interface, its outer source, its End.DX2 SID, the segments it
/// sends to and whether reduced.
pub const SRV6_L2: u64 = 60300;
pub const SRV6_L2_SOURCE: u64 = 60301;
pub const SRV6_L2_SID: u64 = 60302;
pub const SRV6_L2_SEGMENTS: u64 = 60303;
pub const SRV6_L2_REDUCED: u64 = 60304;
/// `ruster-if-srv6-evpn`: an interface that carries EVPN over SRv6 (RFC 8986
/// End.DT2U and End.DT2M, RFC 9252), by interface: its outer source, the routing
/// daemon's VNI it is, and its End.DT2U and End.DT2M SIDs.
pub const SRV6_EVPN: u64 = 60305;
pub const SRV6_EVPN_SOURCE: u64 = 60306;
pub const SRV6_EVPN_VNI: u64 = 60307;
pub const SRV6_EVPN_UNICAST: u64 = 60308;
pub const SRV6_EVPN_MULTICAST: u64 = 60309;
/// `ruster-fib` (state, config false): the counters of each local SRv6 SID (RFC 8986
/// section 6), by SID prefix: packets and bytes. Only the FE writes them.
pub const SRV6_SID_COUNTERS: u64 = 60310;
pub const SRV6_SID_PACKETS: u64 = 60311;
pub const SRV6_SID_BYTES: u64 = 60312;
/// `ruster-evpn`: a remote MAC address of an EVPN (RFC 7432 MAC/IP route, RFC 8365),
/// by VNI and address: the VTEP it is behind. Written by ribd from what routing
/// daemons give.
pub const EVPN_MAC: u64 = 60320;
pub const EVPN_MAC_VTEP: u64 = 60321;
/// `ruster-evpn`: a VTEP that takes the flooded frames of a VNI (RFC 7432 Inclusive
/// Multicast Ethernet Tag route, ingress replication), by VNI and VTEP.
pub const EVPN_FLOOD: u64 = 60325;
/// `ruster-evpn`: the MAC address of a remote host's IP address in an EVPN VNI (the
/// IP of an RFC 7432 MAC/IP route), by VNI and address, and whether it is a router
/// (RFC 9047 ARP/ND extended community): what the bridge answers ARP and ND with
/// (RFC 9161).
pub const EVPN_NEIGHBOR: u64 = 60330;
pub const EVPN_NEIGHBOR_MAC: u64 = 60331;
pub const EVPN_NEIGHBOR_ROUTER: u64 = 60332;
/// `ruster-fe` (state, config false): the FE's counts, by group and name: packets
/// dropped by reason, the firewall's counts. Only the FE writes them.
pub const COUNTER: u64 = 60340;
pub const COUNTER_VALUE: u64 = 60341;

/// Notification: the FE has a packet for a next hop that is not in the neighbor table.
pub const RESOLVE_REQUEST: u64 = 60050;
pub const RESOLVE_REQUEST_INTERFACE: u64 = 60051;
pub const RESOLVE_REQUEST_ADDRESS: u64 = 60052;

/// Every SID above with its schema path, in the order of the `.sid` file.
pub const ALL: &[(&str, u64)] = &[
    ("/ietf-interfaces:interfaces/interface", INTERFACE),
    (
        "/ietf-interfaces:interfaces/interface/enabled",
        INTERFACE_ENABLED,
    ),
    (
        "/ietf-interfaces:interfaces/interface/phys-address",
        INTERFACE_PHYS_ADDRESS,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ietf-ip:ipv4/mtu",
        INTERFACE_MTU,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ietf-network-instance:bind-ni-name",
        INTERFACE_BIND_NI_NAME,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ietf-if-extensions:parent-interface",
        INTERFACE_PARENT,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ietf-if-extensions:encapsulation/ietf-if-vlan-encapsulation:dot1q-vlan/outer-tag/vlan-id",
        INTERFACE_VLAN_ID,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ruster-if-tunnel:tunnel/local-address",
        INTERFACE_TUNNEL_LOCAL,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ruster-if-tunnel:tunnel/remote-address",
        INTERFACE_TUNNEL_REMOTE,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ruster-if-pppoe:pppoe/parent",
        INTERFACE_PPPOE_PARENT,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ruster-if-pppoe:pppoe/session-id",
        INTERFACE_PPPOE_SESSION,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ruster-if-pppoe:pppoe/peer-address",
        INTERFACE_PPPOE_PEER,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ruster-if-ip:tcp-mss/auto",
        INTERFACE_TCP_MSS_AUTO,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ruster-if-ip:tcp-mss/limit",
        INTERFACE_TCP_MSS_LIMIT,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ietf-ip:ipv4/address",
        ADDRESS,
    ),
    (
        "/ietf-interfaces:interfaces/interface/ietf-ip:ipv4/address/prefix-length",
        ADDRESS_PREFIX_LENGTH,
    ),
    ("/ruster-fib:fib/vrf/route", ROUTE),
    ("/ruster-fib:fib/vrf/route/next-hop", ROUTE_NEXT_HOP),
    (
        "/ruster-fib:fib/vrf/route/next-hop/outgoing-interface",
        NEXT_HOP_INTERFACE,
    ),
    (
        "/ruster-fib:fib/vrf/route/next-hop/address",
        NEXT_HOP_ADDRESS,
    ),
    ("/ruster-fib:fib/vrf/route/local", ROUTE_LOCAL),
    ("/ruster-fib:fib/vrf/route/discard", ROUTE_DISCARD),
    ("/ruster-fib:fib/vrf/route/reject", ROUTE_REJECT),
    ("/ruster-fib:fib/vrf/route/lookup-vrf", ROUTE_LOOKUP_VRF),
    ("/ruster-fib:fib/vrf/route/srv6-local/behavior", ROUTE_SRV6_BEHAVIOUR),
    ("/ruster-fib:fib/vrf/route/srv6-local/vrf", ROUTE_SRV6_VRF),
    ("/ruster-fib:fib/vrf/route/srv6-local/outgoing-interface", ROUTE_SRV6_INTERFACE),
    ("/ruster-fib:fib/vrf/route/srv6-local/next-hop-address", ROUTE_SRV6_NEXT_HOP),
    ("/ruster-fib:fib/vrf/route/srv6-encap/source-address", ROUTE_SRV6_SOURCE),
    ("/ruster-fib:fib/vrf/route/srv6-encap/segment", ROUTE_SRV6_SEGMENTS),
    ("/ruster-fib:fib/vrf/route/srv6-encap/reduced", ROUTE_SRV6_REDUCED),
    ("/ruster-fib:fib/vrf/route/srv6-local/locator-block-length", ROUTE_SRV6_CSID_BLOCK),
    ("/ruster-fib:fib/vrf/route/srv6-local/csid-length", ROUTE_SRV6_CSID_LENGTH),
    ("/ruster-neighbor:neighbors/neighbor", NEIGHBOR),
    (
        "/ruster-neighbor:neighbors/neighbor/link-layer-address",
        NEIGHBOR_LINK_LAYER_ADDRESS,
    ),
    ("/ietf-nat:nat/instances/instance", NAT),
    ("/ietf-nat:nat/instances/instance/ruster-nat:inside-interface", NAT_INSIDE),
    ("/ietf-nat:nat/instances/instance/ruster-nat:outside-interface", NAT_OUTSIDE),
    ("/ietf-nat:nat/instances/instance/policy/external-ip-address-pool/external-ip-pool", NAT_EXTERNAL),
    ("/ietf-nat:nat/instances/instance/policy/port-set-restrict/port-range/start-port-number", NAT_FIRST_PORT),
    ("/ietf-nat:nat/instances/instance/policy/port-set-restrict/port-range/end-port-number", NAT_LAST_PORT),
    ("/ietf-nat:nat/instances/instance/policy/port-set-restrict/port-set/psid-offset", NAT_PSID_OFFSET),
    ("/ietf-nat:nat/instances/instance/policy/port-set-restrict/port-set/psid-len", NAT_PSID_LENGTH),
    ("/ietf-nat:nat/instances/instance/policy/port-set-restrict/port-set/psid", NAT_PSID),
    ("/ietf-nat:nat/instances/instance/policy/filtering-type", NAT_FILTERING),
    (
        "/ietf-nat:nat/instances/instance/ruster-nat:ipv4-id-rate-limit",
        NAT_IPV4_ID_RATE_LIMIT,
    ),
    (
        "/ietf-nat:nat/instances/instance/ruster-nat:ports-per-host",
        NAT_PORTS_PER_HOST,
    ),
    (
        "/ietf-nat:nat/instances/instance/ruster-nat:state-per-host",
        NAT_STATE_PER_HOST,
    ),
    (
        "/ietf-nat:nat/instances/instance/mapping-table/mapping-entry",
        NAT_MAPPING,
    ),
    (
        "/ietf-nat:nat/instances/instance/mapping-table/mapping-entry/transport-protocol",
        NAT_MAPPING_PROTOCOL,
    ),
    (
        "/ietf-nat:nat/instances/instance/mapping-table/mapping-entry/internal-src-address",
        NAT_MAPPING_INTERNAL_ADDRESS,
    ),
    (
        "/ietf-nat:nat/instances/instance/mapping-table/mapping-entry/internal-src-port/start-port-number",
        NAT_MAPPING_INTERNAL_PORT,
    ),
    (
        "/ietf-nat:nat/instances/instance/mapping-table/mapping-entry/external-src-port/start-port-number",
        NAT_MAPPING_EXTERNAL_PORT,
    ),
    ("/ruster-firewall:policy", FIREWALL_POLICY),
    ("/ruster-firewall:policy/filtering-type", FIREWALL_POLICY_FILTERING),
    ("/ruster-firewall:policy/outside-interface", FIREWALL_POLICY_OUTSIDE),
    ("/ruster-fe:icmp-errors", ICMP_ERRORS),
    ("/ruster-fe:icmp-errors/ipv4-interval", ICMP_ERRORS_IPV4_INTERVAL),
    ("/ruster-fe:icmp-errors/ipv6-burst", ICMP_ERRORS_IPV6_BURST),
    ("/ruster-fe:icmp-errors/ipv6-interval", ICMP_ERRORS_IPV6_INTERVAL),
    ("/ietf-access-control-list:acls/acl/aces/ace", FIREWALL_RULE),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/ingress-interface", FIREWALL_INGRESS),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/egress-interface", FIREWALL_EGRESS),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/ipv4/source-ipv4-network", FIREWALL_SOURCE),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/ipv4/destination-ipv4-network", FIREWALL_DESTINATION),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/ipv4/protocol", FIREWALL_PROTOCOL),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/l4/source-port/lower-port", FIREWALL_SOURCE_PORT_LOW),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/l4/source-port/upper-port", FIREWALL_SOURCE_PORT_HIGH),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/l4/destination-port/lower-port", FIREWALL_DESTINATION_PORT_LOW),
    ("/ietf-access-control-list:acls/acl/aces/ace/matches/l4/destination-port/upper-port", FIREWALL_DESTINATION_PORT_HIGH),
    ("/ietf-access-control-list:acls/acl/aces/ace/actions/forwarding", FIREWALL_ACTION),
    ("/ruster-punt:punt/class", PUNT),
    ("/ruster-punt:punt/class/kind", PUNT_KIND),
    ("/ruster-punt:punt/class/protocol", PUNT_PROTOCOL),
    ("/ruster-punt:punt/class/first-port", PUNT_FIRST_PORT),
    ("/ruster-punt:punt/class/last-port", PUNT_LAST_PORT),
    ("/ruster-punt:punt/class/interface", PUNT_INTERFACE),
    ("/ruster-punt:punt/class/control", PUNT_CONTROL),
    ("/ruster-punt:punt/class/kernel", PUNT_KERNEL),
    ("/ruster-punt:punt/class/drop", PUNT_DROP),
    ("/ruster-punt:punt/class/rate", PUNT_RATE),
    ("/ruster-punt:punt/class/burst", PUNT_BURST),
    ("/ruster-punt:punt/class/tap", PUNT_TAP),
    ("/ruster-source:pppoe-session", SOURCE_PPPOE),
    ("/ruster-source:pppoe-session/session-id", SOURCE_PPPOE_SESSION),
    ("/ruster-source:pppoe-session/peer-address", SOURCE_PPPOE_PEER),
    ("/ruster-source:pppoe-session/mtu", SOURCE_PPPOE_MTU),
    ("/ruster-source:pppoe-session/lifetime", SOURCE_PPPOE_LIFETIME),
    ("/ruster-source:ipv4-address", SOURCE_IPV4),
    ("/ruster-source:ipv4-address/address", SOURCE_IPV4_ADDRESS),
    ("/ruster-source:ipv4-address/prefix-length", SOURCE_IPV4_PREFIX_LENGTH),
    ("/ruster-source:ipv4-address/lifetime", SOURCE_IPV4_LIFETIME),
    ("/ruster-source:delegated-prefix", SOURCE_PREFIX),
    ("/ruster-source:delegated-prefix/prefix", SOURCE_PREFIX_PREFIX),
    ("/ruster-source:delegated-prefix/prefix-length", SOURCE_PREFIX_PREFIX_LENGTH),
    ("/ruster-source:delegated-prefix/preferred-lifetime", SOURCE_PREFIX_PREFERRED),
    ("/ruster-source:delegated-prefix/valid-lifetime", SOURCE_PREFIX_VALID),
    ("/ruster-source:delegated-prefix/lifetime", SOURCE_PREFIX_LIFETIME),
    ("/ruster-source:ipv6-address", SOURCE_IPV6),
    ("/ruster-source:ipv6-address/address", SOURCE_IPV6_ADDRESS),
    ("/ruster-source:ipv6-address/prefix-length", SOURCE_IPV6_PREFIX_LENGTH),
    ("/ruster-source:ipv6-address/lifetime", SOURCE_IPV6_LIFETIME),
    ("/ruster-source:dns-servers", SOURCE_DNS),
    ("/ruster-source:dns-servers/address", SOURCE_DNS_ADDRESS),
    ("/ruster-source:dns-servers/lifetime", SOURCE_DNS_LIFETIME),
    ("/ruster-bridge:bridges/bridge", BRIDGE),
    ("/ruster-bridge:bridges/bridge/aging-time", BRIDGE_AGING_TIME),
    ("/ruster-bridge:bridges/bridge/max-learned", BRIDGE_MAX_LEARNED),
    ("/ruster-bridge:bridge-ports/bridge-port", BRIDGE_PORT),
    ("/ruster-bridge:bridge-ports/bridge-port/bridge-name", BRIDGE_PORT_BRIDGE),
    ("/ruster-bridge:bridges/bridge/filtering-entry", BRIDGE_MAC),
    ("/ruster-bridge:bridges/bridge/filtering-entry/port", BRIDGE_MAC_PORT),
    ("/ruster-bridge:bridges/bridge/filtering-entry/vtep", BRIDGE_MAC_VTEP),
    ("/ruster-bridge:bridges/bridge/learned-entry", BRIDGE_LEARNED),
    ("/ruster-bridge:bridges/bridge/learned-entry/port", BRIDGE_LEARNED_PORT),
    ("/ruster-bridge:bridges/bridge/learned-entry/vtep", BRIDGE_LEARNED_VTEP),
    ("/ruster-if-tunnel:etherip", ETHERIP),
    ("/ruster-if-tunnel:etherip/local", ETHERIP_LOCAL),
    ("/ruster-if-tunnel:etherip/remote", ETHERIP_REMOTE),
    ("/ruster-if-vxlan:vxlan", VXLAN),
    ("/ruster-if-vxlan:vxlan/vni", VXLAN_VNI),
    ("/ruster-if-vxlan:vxlan/local", VXLAN_LOCAL),
    ("/ruster-if-vxlan:vxlan/remote", VXLAN_REMOTE),
    ("/ruster-if-vxlan:vxlan/port", VXLAN_PORT),
    ("/ruster-if-vxlan:vxlan/underlay-vrf", VXLAN_VRF),
    ("/ruster-if-srv6-l2:srv6-l2", SRV6_L2),
    ("/ruster-if-srv6-l2:srv6-l2/source-address", SRV6_L2_SOURCE),
    ("/ruster-if-srv6-l2:srv6-l2/sid", SRV6_L2_SID),
    ("/ruster-if-srv6-l2:srv6-l2/segment", SRV6_L2_SEGMENTS),
    ("/ruster-if-srv6-l2:srv6-l2/reduced", SRV6_L2_REDUCED),
    ("/ruster-if-srv6-evpn:srv6-evpn", SRV6_EVPN),
    ("/ruster-if-srv6-evpn:srv6-evpn/source-address", SRV6_EVPN_SOURCE),
    ("/ruster-if-srv6-evpn:srv6-evpn/vni", SRV6_EVPN_VNI),
    ("/ruster-if-srv6-evpn:srv6-evpn/unicast-sid", SRV6_EVPN_UNICAST),
    ("/ruster-if-srv6-evpn:srv6-evpn/multicast-sid", SRV6_EVPN_MULTICAST),
    ("/ruster-fib:fib/srv6-sid-counters", SRV6_SID_COUNTERS),
    ("/ruster-fib:fib/srv6-sid-counters/packets", SRV6_SID_PACKETS),
    ("/ruster-fib:fib/srv6-sid-counters/bytes", SRV6_SID_BYTES),
    ("/ruster-evpn:evpn/mac", EVPN_MAC),
    ("/ruster-evpn:evpn/mac/vtep", EVPN_MAC_VTEP),
    ("/ruster-evpn:evpn/flood", EVPN_FLOOD),
    ("/ruster-evpn:evpn/neighbor", EVPN_NEIGHBOR),
    ("/ruster-evpn:evpn/neighbor/mac", EVPN_NEIGHBOR_MAC),
    ("/ruster-evpn:evpn/neighbor/router", EVPN_NEIGHBOR_ROUTER),
    ("/ruster-fe:counters/counter", COUNTER),
    ("/ruster-fe:counters/counter/value", COUNTER_VALUE),
    ("/ruster-neighbor:resolve-request", RESOLVE_REQUEST),
    (
        "/ruster-neighbor:resolve-request/interface",
        RESOLVE_REQUEST_INTERFACE,
    ),
    (
        "/ruster-neighbor:resolve-request/address",
        RESOLVE_REQUEST_ADDRESS,
    ),
];
