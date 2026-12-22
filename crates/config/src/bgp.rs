//! `[bgp]`: BGP, which the routing daemon speaks and its bridge configures.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use ruster_proto::table::DEFAULT_VRF;

use crate::{Interface, Isis, Ospf, VERSION};

/// BGP, every value given: in the default VRF, and in the VRFs of `vrf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Bgp {
    /// The router's AS number.
    #[serde(rename = "as")]
    pub asn: u32,
    /// The BGP Identifier, an IPv4 address.
    pub router_id: String,
    /// The prefixes it announces, IPv4 or IPv6.
    pub networks: Vec<String>,
    /// None or one: a file of FRR settings that ruster-frr adds to FRR's
    /// configuration as it is (route-maps and the like).
    pub include: Vec<String>,
    pub neighbor: Vec<BgpNeighbor>,
    /// BGP in the other VRFs, one each. Not written when there is none, so that a
    /// ruster from before still reads the lock.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrf: Vec<BgpVrf>,
}

/// BGP in one VRF other than the default one, every value given: its own
/// sessions and routes, apart from the other VRFs'.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BgpVrf {
    /// The VRF.
    pub name: String,
    /// The router's AS number in this VRF.
    #[serde(rename = "as")]
    pub asn: u32,
    pub router_id: String,
    /// The prefixes it announces in this VRF.
    pub networks: Vec<String>,
    pub neighbor: Vec<BgpNeighbor>,
}

/// One BGP neighbor. The session carries the unicast routes of its address's
/// family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BgpNeighbor {
    pub address: String,
    pub remote_as: u32,
    /// None or one.
    pub description: Vec<String>,
    /// The session also carries EVPN (l2vpn evpn, RFC 7432), with bird-rs only.
    /// Not written when false, so that a ruster from before still reads the lock.
    #[serde(default, skip_serializing_if = "is_false")]
    pub evpn: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// An EVPN VNI of the router, which confd works out from the VXLAN and SRv6 EVPN
/// interfaces that are bridge members, for the routing daemon's bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct EvpnVni {
    pub vni: u32,
    /// The bridge the interface is a member of.
    pub bridge: String,
    /// `vxlan` or `srv6`.
    pub encapsulation: String,
    /// The VXLAN interface's local address, or the SRv6 source address.
    pub router_address: String,
    /// None or one each, for `srv6`: the router's End.DT2U and End.DT2M SIDs.
    pub unicast_sid: Vec<String>,
    pub multicast_sid: Vec<String>,
}

/// A prefix of one of the default VRF's interfaces, which `ruster-frr` uses to find
/// the interface of a next hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Connected {
    pub interface: String,
    /// `network/len`.
    pub prefix: String,
    /// The interface's link-local address (from its MAC address), which the
    /// router gives an IPv6 neighbor on the link as its next hop.
    pub link_local: String,
}

/// `[bgp]` of `ruster.toml`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct BgpEntry {
    #[serde(rename = "as")]
    asn: u32,
    router_id: Option<String>,
    #[serde(default)]
    networks: Vec<String>,
    include: Option<String>,
    #[serde(default)]
    neighbor: Vec<NeighborEntry>,
    #[serde(default)]
    vrf: Vec<VrfEntry>,
}

/// `[[bgp.vrf]]` of `ruster.toml`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct VrfEntry {
    name: String,
    #[serde(rename = "as")]
    asn: Option<u32>,
    router_id: Option<String>,
    #[serde(default)]
    networks: Vec<String>,
    #[serde(default)]
    neighbor: Vec<NeighborEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct NeighborEntry {
    address: String,
    remote_as: u32,
    description: Option<String>,
    evpn: Option<bool>,
}

/// `[bgp]`: the router ID is the first IPv4 address of the VRF's interfaces when
/// not given, and a VRF has the AS number of `[bgp]` when it gives none.
pub(crate) fn resolve(entry: BgpEntry, interfaces: &[Interface]) -> Result<Bgp, String> {
    let router_id = match entry.router_id {
        Some(id) => id,
        None => first_ipv4(interfaces)
            .ok_or("bgp: give router-id; no interface of the default VRF has an ipv4 address")?,
    };
    let neighbors = |entries: Vec<NeighborEntry>| {
        entries
            .into_iter()
            .map(|n| BgpNeighbor {
                address: n.address,
                remote_as: n.remote_as,
                description: n.description.into_iter().collect(),
                evpn: n.evpn.unwrap_or(false),
            })
            .collect()
    };
    let mut vrf = Vec::new();
    for v in entry.vrf {
        let router_id = match v.router_id {
            Some(id) => id,
            None => first_ipv4_of(interfaces, &v.name).ok_or_else(|| {
                format!(
                    "bgp vrf {:?}: give router-id; no interface of the VRF has an ipv4 address",
                    v.name
                )
            })?,
        };
        vrf.push(BgpVrf {
            name: v.name,
            asn: v.asn.unwrap_or(entry.asn),
            router_id,
            networks: v.networks,
            neighbor: neighbors(v.neighbor),
        });
    }
    Ok(Bgp {
        asn: entry.asn,
        router_id,
        networks: entry.networks,
        include: entry.include.into_iter().collect(),
        neighbor: neighbors(entry.neighbor),
        vrf,
    })
}

/// The first IPv4 address of the default VRF's enabled interfaces: the router ID
/// when none is given.
pub(crate) fn first_ipv4(interfaces: &[Interface]) -> Option<String> {
    first_ipv4_of(interfaces, DEFAULT_VRF)
}

/// The first IPv4 address of the enabled interfaces of `vrf`.
fn first_ipv4_of(interfaces: &[Interface], vrf: &str) -> Option<String> {
    interfaces
        .iter()
        .filter(|i| i.vrf == vrf && i.enabled)
        .flat_map(|i| &i.ipv4)
        .find_map(|a| a.split_once('/').map(|(a, _)| a.to_owned()))
}

/// The name of the TAP device in the kernel's namespace that stands for FE
/// interface `interface`, where FRR speaks IS-IS and OSPF
/// (`docs/design/overlay.md` section 6).
pub fn tap_device(interface: &str) -> String {
    format!("{TAP_PREFIX}{interface}")
}

/// What [`tap_device`] puts before the interface's name.
pub const TAP_PREFIX: &str = "rp-";

/// What `ruster-frr` takes: the routing protocols, and the default VRF's
/// interfaces that confd worked out from the configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frr {
    pub bgp: Option<Bgp>,
    pub isis: Option<Isis>,
    pub ospf: Option<Ospf>,
    pub ospf6: Option<Ospf>,
    pub connected: Vec<Connected>,
    /// The same for each VRF with BGP ([`BgpVrf`]), by its name.
    pub vrf_connected: BTreeMap<String, Vec<Connected>>,
    /// The router's EVPN VNIs (for `ruster-bird`; `ruster-frr` gets none).
    pub evpn: Vec<EvpnVni>,
}

/// The kernel routing table of a VRF other than `default`: from a hash of its name
/// (FNV-1a), above the tables Linux and distributions use. confd makes the VRF's
/// device with it, and the routing daemon's routes of the VRF carry it.
pub fn vrf_table(vrf: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in vrf.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    1_000 + hash % 0x7fff_0000
}

/// The name of a VRF's device in the kernel's namespace, which the routing
/// daemon knows the VRF by.
pub fn vrf_device(vrf: &str) -> String {
    format!("vrf-{vrf}")
}

/// The prefixes of one VRF's interfaces in the part.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VrfPart {
    name: String,
    connected: Vec<Connected>,
}

/// The part of the lock form that `ruster-frr` takes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrrPart {
    version: u32,
    bgp: Vec<Bgp>,
    #[serde(default)]
    isis: Vec<Isis>,
    #[serde(default)]
    ospf: Vec<Ospf>,
    #[serde(default)]
    ospf6: Vec<Ospf>,
    connected: Vec<Connected>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    vrf: Vec<VrfPart>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    evpn: Vec<EvpnVni>,
}

/// `ruster-frr`'s part of the lock form as TOML text: `version = 1`, `bgp`, `isis`,
/// `ospf` and `ospf6` (each none or one), `connected`, the prefixes of the
/// default VRF's interfaces that confd worked out from them, and `vrf`, the same
/// for each VRF with BGP (`name` and `connected`).
pub fn frr_part(frr: &Frr) -> String {
    let part = FrrPart {
        version: VERSION,
        bgp: frr.bgp.iter().cloned().collect(),
        isis: frr.isis.iter().cloned().collect(),
        ospf: frr.ospf.iter().cloned().collect(),
        ospf6: frr.ospf6.iter().cloned().collect(),
        connected: frr.connected.clone(),
        vrf: frr
            .vrf_connected
            .iter()
            .map(|(name, connected)| VrfPart {
                name: name.clone(),
                connected: connected.clone(),
            })
            .collect(),
        evpn: frr.evpn.clone(),
    };
    toml::to_string(&part).expect("the lock form is plain TOML")
}

/// Reads `ruster-frr`'s part of the lock form ([`frr_part`]).
pub fn parse_frr_part(text: &str) -> Result<Frr, String> {
    crate::check_version(text)?;
    let part: FrrPart = toml::from_str(text).map_err(|e| crate::toml_error(text, &e))?;
    fn one<T>(what: &str, list: Vec<T>) -> Result<Option<T>, String> {
        if list.len() > 1 {
            return Err(format!("{what} takes at most one value"));
        }
        Ok(list.into_iter().next())
    }
    Ok(Frr {
        bgp: one("bgp", part.bgp)?,
        isis: one("isis", part.isis)?,
        ospf: one("ospf", part.ospf)?,
        ospf6: one("ospf6", part.ospf6)?,
        connected: part.connected,
        vrf_connected: part
            .vrf
            .into_iter()
            .map(|vrf| (vrf.name, vrf.connected))
            .collect(),
        evpn: part.evpn,
    })
}
