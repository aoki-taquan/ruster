//! The routes zebra gives over FPM, as ribd's routes of source `frr`.
//!
//! zebra runs in the router's kernel namespace, where the FE's interfaces are one
//! TUN device per VRF with the router's addresses, and a TAP device
//! `rp-<interface>` for each interface that runs IS-IS or OSPF
//! (`docs/design/overlay.md` section 6). A next hop through a TAP device is on that
//! FE interface: it goes to ribd as the interface and the gateway, a link-local one
//! too ([`Routes::set_taps`] says which index is which TAP). A next hop through the
//! TUN device is a gateway address only. When every such gateway of a route is on
//! an interface's prefix (from confd's `frr` part, [`ruster_config::Connected`]),
//! the next hops go to ribd as the interface of the longest such prefix and the
//! gateway. Otherwise (a BGP neighbor more than one hop away, whose next hop zebra
//! resolved through the kernel's default route) the route goes to ribd with its
//! gateways only, and ribd resolves them through its own routes
//! (`ruster_ribd::resolve`). A link-local gateway not through a TAP, which says
//! nothing of its link, or none at all (a connected route, which confd gives ribd
//! itself) is left out, and a route with no next hop left is not given to ribd.
//!
//! The main table is the default VRF's. The table of a VRF with BGP
//! ([`ruster_config::vrf_table`], [`Routes::set_connected`] says which there are)
//! is that VRF's: its routes go to ribd in that VRF, and their gateways are
//! looked up among that VRF's prefixes. The routes of other tables are held and
//! not given: zebra sends a route once, and a table may be a VRF's later (BGP
//! comes to the VRF, or zebra connects before confd's part is taken). A blackhole route is a discard
//! route, an unreachable or prohibit route a reject route; other route types are
//! not given.
//!
//! zebra gives an IPv6 route learned from a neighbor on the link with the
//! neighbor's link-local address as the next hop, unless told to prefer the global
//! one; `ruster-frr` tells bgpd so in the configuration it writes.
//!
//! zebra sends every route again when it connects; nothing marks the end. When FPM
//! connects again the routes held are marked stale ([`Routes::mark_stale`]); each
//! route sent again is no longer stale, and the owner removes the rest
//! ([`Routes::sweep`]) once zebra has been quiet for a while.
//!
//! # Standards
//!
//! - RFC 8349 (`ietf-routing`): a route has next hops with an outgoing interface and
//!   an address, or is a blackhole (discard) or unreachable (reject) route.
//!
//! Deviations: a prohibit
//! route rejects with the same Destination Unreachable as an unreachable one.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ruster_config::Connected;
use ruster_proto::table::{network, Change, Key, NextHop, RouteAction, Value, DEFAULT_VRF};

use crate::fpm::{Kind, Route};

fn is_link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(a) if a.is_unicast_link_local())
}

/// The TAP devices in this namespace (`rp-<interface>`): each one's index, with
/// the FE interface it stands for.
pub fn tap_indexes() -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    let Ok(devices) = std::fs::read_dir("/sys/class/net") else {
        return out;
    };
    for device in devices.flatten() {
        let name = device.file_name().to_string_lossy().into_owned();
        let Some(interface) = name.strip_prefix(ruster_config::TAP_PREFIX) else {
            continue;
        };
        let index = std::fs::read_to_string(device.path().join("ifindex"))
            .ok()
            .and_then(|t| t.trim().parse().ok());
        if let Some(index) = index {
            out.insert(index, interface.to_owned());
        }
    }
    out
}

/// The kernel's main table: the default VRF's.
pub const MAIN_TABLE: u32 = 254;
/// The most routes held; zebra's further prefixes are refused.
pub const ROUTES_MAX: usize = 1_000_000;

/// What zebra holds for one prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Held {
    /// The gateways of its next hops, with the kernel's interface index.
    Forward(Vec<(IpAddr, Option<u32>)>),
    Discard,
    Reject,
}

/// A route's place: its kernel table and its prefix.
type At = (u32, IpAddr, u8);

/// zebra's routes, and the interfaces that map their next hops.
#[derive(Debug)]
pub struct Routes {
    /// The VRF of each kernel table routes are given to ribd for: the default
    /// one's, and those of the VRFs with BGP.
    tables: BTreeMap<u32, String>,
    /// The prefixes as they were given: the default VRF's, and each other VRF's.
    links: (Vec<Connected>, BTreeMap<String, Vec<Connected>>),
    /// Table, network, prefix length, interface.
    connected: Vec<(u32, IpAddr, u8, String)>,
    /// Every table's routes: those of a table that is no VRF's (yet) are held
    /// and not given, since zebra sends a route once.
    held: BTreeMap<At, Held>,
    /// The TAP devices' indexes, with the FE interface each stands for.
    taps: BTreeMap<u32, String>,
    stale: BTreeSet<At>,
    /// Routes not taken or not given: a table that is no VRF's, another type, or
    /// past [`ROUTES_MAX`].
    pub passed_over: u64,
    /// Next hops left out: no gateway, or a link-local one.
    pub hops_left_out: u64,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            tables: BTreeMap::from([(MAIN_TABLE, DEFAULT_VRF.to_owned())]),
            links: Default::default(),
            connected: Vec::new(),
            held: BTreeMap::new(),
            taps: BTreeMap::new(),
            stale: BTreeSet::new(),
            passed_over: 0,
            hops_left_out: 0,
        }
    }
}

impl Routes {
    pub fn new() -> Self {
        Self::default()
    }

    /// ribd's key of the route at `at`; of no VRF when its table is none's.
    fn key(&self, (table, prefix, len): At) -> Key {
        Key::Route {
            vrf: self.tables.get(&table).cloned().unwrap_or_default(),
            prefix,
            len,
        }
    }

    /// What changed for ribd between `before` and now for the routes at `keys`.
    fn changed(&self, keys: Vec<At>, before: Vec<Change>) -> Vec<Change> {
        let mut out = Vec::new();
        for (at, before) in keys.into_iter().zip(before) {
            let now = self.change(at);
            if now == before {
                continue;
            }
            // Its table is another VRF's, or none's, now: it goes from where it was.
            let moved = now.key != before.key;
            if moved && before.value.is_some() {
                out.push(Change::delete(before.key));
            }
            if now.value.is_some() || !moved {
                out.push(now);
            }
        }
        out
    }

    /// How many routes of the VRFs' tables are held.
    pub fn len(&self) -> usize {
        self.held
            .keys()
            .filter(|at| self.tables.contains_key(&at.0))
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Takes the TAP devices' indexes and the FE interfaces they stand for; the
    /// changes for ribd of every route whose next hops map differently now.
    pub fn set_taps(&mut self, taps: BTreeMap<u32, String>) -> Vec<Change> {
        if taps == self.taps {
            return Vec::new();
        }
        let keys: Vec<At> = self.held.keys().copied().collect();
        let before: Vec<Change> = keys.iter().map(|&k| self.change(k)).collect();
        self.taps = taps;
        self.changed(keys, before)
    }

    /// Takes the prefixes of the default VRF's interfaces; the changes for ribd of
    /// every route whose next hops map differently now.
    pub fn set_connected(&mut self, connected: &[Connected]) -> Vec<Change> {
        self.links.0 = connected.to_vec();
        self.relink()
    }

    /// Takes the VRFs with BGP, by name, each with the prefixes of its interfaces.
    /// Routes are taken for these VRFs from now on. The changes for ribd: the
    /// routes of a VRF that is not among them any more are deleted, and every
    /// route whose next hops map differently now is given again.
    pub fn set_vrfs(&mut self, of_vrfs: &BTreeMap<String, Vec<Connected>>) -> Vec<Change> {
        self.links.1.clone_from(of_vrfs);
        self.relink()
    }

    fn relink(&mut self) -> Vec<Change> {
        let (connected, of_vrfs) = std::mem::take(&mut self.links);
        let out = self.link(&connected, &of_vrfs);
        self.links = (connected, of_vrfs);
        out
    }

    fn link(
        &mut self,
        connected: &[Connected],
        of_vrfs: &BTreeMap<String, Vec<Connected>>,
    ) -> Vec<Change> {
        let keys: Vec<At> = self.held.keys().copied().collect();
        let before: Vec<Change> = keys.iter().map(|&k| self.change(k)).collect();
        // Two names with one table: the first has it (confd refuses such VRFs).
        let mut tables = BTreeMap::from([(MAIN_TABLE, DEFAULT_VRF.to_owned())]);
        for name in of_vrfs.keys().filter(|name| *name != DEFAULT_VRF) {
            tables
                .entry(ruster_config::vrf_table(name))
                .or_insert_with(|| name.clone());
        }
        let mut all = Vec::new();
        let lists = std::iter::once((DEFAULT_VRF, connected)).chain(
            of_vrfs
                .iter()
                .map(|(name, list)| (name.as_str(), &list[..])),
        );
        for (name, list) in lists {
            let Some((&table, _)) = tables.iter().find(|(_, of)| *of == name) else {
                continue;
            };
            all.extend(list.iter().filter_map(|c| {
                let (address, len) = c.prefix.split_once('/')?;
                let address: IpAddr = address.parse().ok()?;
                let len: u8 = len.parse().ok()?;
                let max = if address.is_ipv4() { 32 } else { 128 };
                (len <= max).then(|| (table, network(address, len), len, c.interface.clone()))
            }));
        }
        self.tables = tables;
        self.connected = all;
        // Longest first, so the first that holds a gateway is the longest match.
        self.connected.sort_by_key(|c| std::cmp::Reverse(c.2));
        self.changed(keys, before)
    }

    /// The interface of the VRF of `table` whose prefix holds `gateway`.
    fn interface(&self, table: u32, gateway: IpAddr) -> Option<&str> {
        self.connected
            .iter()
            .find(|(of, n, len, _)| {
                *of == table && n.is_ipv4() == gateway.is_ipv4() && network(gateway, *len) == *n
            })
            .map(|(_, _, _, name)| name.as_str())
    }

    /// The change for ribd that makes it hold what is held for `at`.
    fn change(&self, at: At) -> Change {
        let action = match self.held.get(&at) {
            None => None,
            // Held for when its table is a VRF's.
            Some(_) if !self.tables.contains_key(&at.0) => None,
            Some(Held::Discard) => Some(RouteAction::Discard),
            Some(Held::Reject) => Some(RouteAction::Reject),
            Some(Held::Forward(gateways)) => {
                // Through a TAP device, the FE interface it stands for; else by
                // the prefix the gateway is on. A link-local one only through a TAP.
                let interface = |gateway: IpAddr, oif: Option<u32>| {
                    oif.and_then(|i| self.taps.get(&i))
                        .map(String::as_str)
                        .or_else(|| {
                            self.interface(at.0, gateway)
                                .filter(|_| !is_link_local(gateway))
                        })
                };
                let usable: Vec<(IpAddr, Option<u32>)> = gateways
                    .iter()
                    .copied()
                    .filter(|&(g, oif)| !is_link_local(g) || interface(g, oif).is_some())
                    .collect();
                let hops: Option<Vec<NextHop>> = usable
                    .iter()
                    .map(|&(gateway, oif)| {
                        Some(NextHop {
                            interface: interface(gateway, oif)?.to_owned(),
                            address: Some(gateway),
                        })
                    })
                    .collect();
                match hops {
                    _ if usable.is_empty() => None,
                    Some(hops) => Some(RouteAction::Forward(hops)),
                    None => {
                        let mut only: Vec<IpAddr> = Vec::new();
                        // ribd resolves these through its own routes; a link-local
                        // gateway says nothing of its link there.
                        for &(g, _) in &usable {
                            // Nor is an address of no host a gateway ribd takes.
                            let host = !g.is_unspecified() && !g.is_multicast() && !g.is_loopback();
                            if host && !is_link_local(g) && !only.contains(&g) {
                                only.push(g);
                            }
                        }
                        (!only.is_empty()).then_some(RouteAction::Gateways(only))
                    }
                }
            }
        };
        match action {
            Some(action) => Change::set(self.key(at), Value::Route(action)),
            None => Change::delete(self.key(at)),
        }
    }

    /// Takes the route messages of one frame; the changes for ribd, one per prefix
    /// at most: zebra sends an update as a delete and the new route in one frame,
    /// and ribd gets only the new route, so it never goes without it in between.
    pub fn take_frame(&mut self, routes: &[Route]) -> Vec<Change> {
        let mut out: Vec<Change> = Vec::new();
        for route in routes {
            if let Some(change) = self.take(route) {
                match out.iter_mut().find(|c| c.key == change.key) {
                    Some(earlier) => *earlier = change,
                    None => out.push(change),
                }
            }
        }
        out
    }

    /// Takes one route message; the change for ribd, if it is one ribd may care
    /// about.
    pub fn take(&mut self, route: &Route) -> Option<Change> {
        if !self.tables.contains_key(&route.table) {
            self.passed_over += 1;
        }
        let at = (route.table, route.prefix, route.len);
        let given_before = self.held.contains_key(&at) && self.change(at).value.is_some();
        self.stale.remove(&at);
        let held = match (route.new, route.kind) {
            (false, _) => None,
            (true, Kind::Blackhole) => Some(Held::Discard),
            (true, Kind::Unreachable) => Some(Held::Reject),
            (true, Kind::Unicast) => {
                let mut gateways: Vec<(IpAddr, Option<u32>)> = Vec::new();
                for hop in &route.hops {
                    match hop.gateway {
                        Some(g) if gateways.contains(&(g, hop.oif)) => {}
                        // Kept: a TAP device may be known later.
                        Some(g)
                            if is_link_local(g)
                                && !hop.oif.is_some_and(|i| self.taps.contains_key(&i)) =>
                        {
                            self.hops_left_out += 1;
                            gateways.push((g, hop.oif));
                        }
                        Some(g) => gateways.push((g, hop.oif)),
                        None => self.hops_left_out += 1,
                    }
                }
                (!gateways.is_empty()).then_some(Held::Forward(gateways))
            }
            (true, Kind::Other(_)) => {
                self.passed_over += 1;
                None
            }
        };
        match held {
            Some(held) => {
                // Those zebra has not sent again since it connected are on their way
                // out: they do not count against the routes it sends now.
                if !self.held.contains_key(&at) && self.held.len() - self.stale.len() >= ROUTES_MAX
                {
                    self.passed_over += 1;
                    return None;
                }
                self.held.insert(at, held);
            }
            None => {
                self.held.remove(&at)?;
            }
        }
        // Nothing to take back from ribd for a route it was never given.
        let change = self.change(at);
        (given_before || change.value.is_some()).then_some(change)
    }

    /// Marks every route held as stale: zebra connected again and sends them anew.
    pub fn mark_stale(&mut self) {
        self.stale = self.held.keys().copied().collect();
    }

    /// Removes the routes zebra did not send again; their deletes for ribd.
    pub fn sweep(&mut self) -> Vec<Change> {
        let stale = std::mem::take(&mut self.stale);
        let mut out = Vec::new();
        for at in stale {
            let given = self.change(at).value.is_some();
            if self.held.remove(&at).is_some() && given {
                out.push(Change::delete(self.key(at)));
            }
        }
        out
    }

    /// Removes every route; their deletes for ribd.
    pub fn clear(&mut self) -> Vec<Change> {
        self.stale.clear();
        let held = std::mem::take(&mut self.held);
        held.into_keys()
            .filter(|at| self.tables.contains_key(&at.0))
            .map(|at| Change::delete(self.key(at)))
            .collect()
    }
}
