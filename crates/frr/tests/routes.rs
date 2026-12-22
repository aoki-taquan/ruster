//! zebra's routes as ribd's: the next hops' interfaces, the kinds, and what is left
//! out.

use std::net::IpAddr;

use ruster_config::Connected;
use ruster_frr::fpm::{Hop, Kind, Route};
use ruster_frr::routes::{Routes, MAIN_TABLE};
use ruster_proto::table::{Change, Key, NextHop, RouteAction, Value};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn connected() -> Vec<Connected> {
    [
        ("wan", "198.51.100.0/24"),
        ("wan2", "198.51.100.128/25"),
        ("wan", "2001:db8:100::/64"),
        ("lan", "192.0.2.0/24"),
    ]
    .into_iter()
    .map(|(i, p)| Connected {
        interface: i.into(),
        prefix: p.into(),
        link_local: "fe80::1".into(),
    })
    .collect()
}

fn route(new: bool, prefix: &str, len: u8, kind: Kind, gateways: &[&str]) -> Route {
    Route {
        new,
        prefix: ip(prefix),
        len,
        table: MAIN_TABLE,
        kind,
        hops: gateways
            .iter()
            .map(|g| Hop {
                gateway: (!g.is_empty()).then(|| ip(g)),
                oif: Some(3),
            })
            .collect(),
    }
}

fn key(prefix: &str, len: u8) -> Key {
    Key::Route {
        vrf: "default".into(),
        prefix: ip(prefix),
        len,
    }
}

fn forward(hops: &[(&str, &str)]) -> Value {
    Value::Route(RouteAction::Forward(
        hops.iter()
            .map(|(i, a)| NextHop {
                interface: (*i).into(),
                address: Some(ip(a)),
            })
            .collect(),
    ))
}

#[test]
fn next_hops_take_the_interface_of_the_longest_prefix() {
    let mut routes = Routes::new();
    assert!(routes.set_connected(&connected()).is_empty());
    let got = routes.take(&route(
        true,
        "203.0.113.0",
        24,
        Kind::Unicast,
        &["198.51.100.10", "198.51.100.200", "198.51.100.10"],
    ));
    assert_eq!(
        got,
        Some(Change::set(
            key("203.0.113.0", 24),
            forward(&[("wan", "198.51.100.10"), ("wan2", "198.51.100.200")])
        )),
        "ECMP, the same next hop once"
    );
    let v6 = routes.take(&route(
        true,
        "2001:db8:203::",
        48,
        Kind::Unicast,
        &["2001:db8:100::10"],
    ));
    assert_eq!(
        v6,
        Some(Change::set(
            key("2001:db8:203::", 48),
            forward(&[("wan", "2001:db8:100::10")])
        ))
    );
    // A link-local next hop and none at all are left out.
    let left_out = routes.take(&route(
        true,
        "2001:db8:204::",
        48,
        Kind::Unicast,
        &["fe80::1", ""],
    ));
    assert_eq!(left_out, None, "nothing for ribd");
    assert_eq!(routes.hops_left_out, 2);
    // A gateway on no interface (a neighbor more than one hop away): ribd gets
    // every gateway of the route, without interfaces, and resolves them.
    let multihop = routes.take(&route(
        true,
        "10.0.0.0",
        8,
        Kind::Unicast,
        &["10.9.9.9", "fe80::1", "192.0.2.254"],
    ));
    assert_eq!(
        multihop,
        Some(Change::set(
            key("10.0.0.0", 8),
            Value::Route(RouteAction::Gateways(vec![
                ip("10.9.9.9"),
                ip("192.0.2.254")
            ]))
        ))
    );
    // A connected route (no gateway) is not ribd's from here.
    assert_eq!(
        routes.take(&route(true, "198.51.100.0", 24, Kind::Unicast, &[""])),
        None
    );
    // The one with a link-local next hop is held, for when its TAP is known.
    assert_eq!(routes.len(), 4);
}

#[test]
fn kinds_tables_and_deletes() {
    let mut routes = Routes::new();
    routes.set_connected(&connected());
    let blackhole = routes.take(&route(true, "10.0.0.0", 8, Kind::Blackhole, &[]));
    assert_eq!(
        blackhole,
        Some(Change::set(
            key("10.0.0.0", 8),
            Value::Route(RouteAction::Discard)
        ))
    );
    let reject = routes.take(&route(true, "10.1.0.0", 16, Kind::Unreachable, &[]));
    assert_eq!(
        reject,
        Some(Change::set(
            key("10.1.0.0", 16),
            Value::Route(RouteAction::Reject)
        ))
    );
    assert_eq!(
        routes.take(&route(true, "10.2.0.0", 16, Kind::Other(2), &[])),
        None
    );
    let mut other_table = route(true, "10.3.0.0", 16, Kind::Unicast, &["198.51.100.10"]);
    other_table.table = 1_000;
    assert_eq!(routes.take(&other_table), None);
    assert_eq!(routes.passed_over, 2);
    // A delete of a held route, and of one not held.
    assert_eq!(
        routes.take(&route(false, "10.0.0.0", 8, Kind::Unicast, &[])),
        Some(Change::delete(key("10.0.0.0", 8)))
    );
    assert_eq!(
        routes.take(&route(false, "10.9.0.0", 16, Kind::Unicast, &[])),
        None
    );
    // A route that becomes one ribd cannot use is deleted.
    assert_eq!(
        routes.take(&route(true, "10.1.0.0", 16, Kind::Other(2), &[])),
        Some(Change::delete(key("10.1.0.0", 16)))
    );
    assert!(routes.is_empty());
}

#[test]
fn new_prefixes_remap_the_next_hops() {
    let mut routes = Routes::new();
    routes.set_connected(&connected());
    routes.take(&route(
        true,
        "203.0.113.0",
        24,
        Kind::Unicast,
        &["198.51.100.10"],
    ));
    let moved = vec![Connected {
        interface: "wan3".into(),
        prefix: "198.51.100.0/24".into(),
        link_local: "fe80::1".into(),
    }];
    assert_eq!(
        routes.set_connected(&moved),
        [Change::set(
            key("203.0.113.0", 24),
            forward(&[("wan3", "198.51.100.10")])
        )]
    );
    assert_eq!(
        routes.set_connected(&[]),
        [Change::set(
            key("203.0.113.0", 24),
            Value::Route(RouteAction::Gateways(vec![ip("198.51.100.10")]))
        )],
        "left to ribd to resolve"
    );
}

#[test]
fn routes_not_sent_again_are_swept() {
    let mut routes = Routes::new();
    routes.set_connected(&connected());
    for prefix in ["10.0.0.0", "10.1.0.0", "10.2.0.0"] {
        routes.take(&route(true, prefix, 16, Kind::Unicast, &["198.51.100.10"]));
    }
    routes.mark_stale();
    routes.take(&route(
        true,
        "10.0.0.0",
        16,
        Kind::Unicast,
        &["198.51.100.10"],
    ));
    routes.take(&route(false, "10.1.0.0", 16, Kind::Unicast, &[]));
    assert_eq!(routes.sweep(), [Change::delete(key("10.2.0.0", 16))]);
    assert!(routes.sweep().is_empty());
    assert_eq!(routes.clear(), [Change::delete(key("10.0.0.0", 16))]);
}

#[test]
fn an_update_in_one_frame_is_one_change() {
    let mut routes = Routes::new();
    routes.set_connected(&connected());
    routes.take(&route(
        true,
        "10.0.0.0",
        8,
        Kind::Unicast,
        &["198.51.100.10"],
    ));
    let update = [
        route(false, "10.0.0.0", 8, Kind::Unicast, &[]),
        route(true, "10.0.0.0", 8, Kind::Unicast, &["192.0.2.254"]),
        route(true, "10.1.0.0", 16, Kind::Blackhole, &[]),
    ];
    assert_eq!(
        routes.take_frame(&update),
        [
            Change::set(key("10.0.0.0", 8), forward(&[("lan", "192.0.2.254")])),
            Change::set(key("10.1.0.0", 16), Value::Route(RouteAction::Discard)),
        ]
    );
}

#[test]
fn new_prefixes_change_only_the_routes_they_move() {
    let mut routes = Routes::new();
    routes.set_connected(&connected());
    routes.take(&route(
        true,
        "10.0.0.0",
        8,
        Kind::Unicast,
        &["198.51.100.10"],
    ));
    routes.take(&route(
        true,
        "10.1.0.0",
        16,
        Kind::Unicast,
        &["192.0.2.254", "192.0.2.254"],
    ));
    let mut fewer = connected();
    fewer.retain(|c| c.interface != "wan");
    assert_eq!(
        routes.set_connected(&fewer),
        [Change::set(
            key("10.0.0.0", 8),
            Value::Route(RouteAction::Gateways(vec![ip("198.51.100.10")]))
        )]
    );
    assert!(routes.set_connected(&fewer).is_empty());
    assert_eq!(
        routes.set_connected(&connected()),
        [Change::set(
            key("10.0.0.0", 8),
            forward(&[("wan", "198.51.100.10")])
        )]
    );
}

#[test]
fn next_hops_through_a_tap_are_on_its_interface_link_local_ones_too() {
    let mut routes = Routes::new();
    routes.set_connected(&connected());
    let through = |gateway: &str, oif: u32| Hop {
        gateway: Some(ip(gateway)),
        oif: Some(oif),
    };
    let mut learned = route(true, "2001:db8:9::", 48, Kind::Unicast, &[]);
    learned.hops = vec![through("fe80::2", 7)];
    // Before the TAP's index is known the link-local next hop is not usable.
    assert_eq!(routes.take(&learned), None);
    let mut taps = std::collections::BTreeMap::new();
    taps.insert(7, "p1".to_owned());
    taps.insert(8, "p2".to_owned());
    assert_eq!(
        routes.set_taps(taps.clone()),
        [Change::set(
            key("2001:db8:9::", 48),
            forward(&[("p1", "fe80::2")])
        )]
    );
    assert!(routes.set_taps(taps).is_empty(), "nothing changed");
    // Two next hops, one through each TAP, and a gateway not on any prefix:
    // the TAP gives the interface whatever the prefixes say.
    let mut ecmp = route(true, "10.0.0.0", 8, Kind::Unicast, &[]);
    ecmp.hops = vec![through("10.9.0.2", 7), through("fe80::3", 8)];
    assert_eq!(
        routes.take(&ecmp),
        Some(Change::set(
            key("10.0.0.0", 8),
            forward(&[("p1", "10.9.0.2"), ("p2", "fe80::3")])
        ))
    );
    // A next hop through the TUN on no prefix: ribd resolves the gateways, and a
    // link-local one is not among them.
    let mut mixed = route(true, "10.1.0.0", 16, Kind::Unicast, &[]);
    mixed.hops = vec![through("fe80::3", 8), through("10.9.9.9", 3)];
    assert_eq!(
        routes.take(&mixed),
        Some(Change::set(
            key("10.1.0.0", 16),
            Value::Route(RouteAction::Gateways(vec![ip("10.9.9.9")]))
        ))
    );
    // The TAP goes: back to what the prefixes say.
    let changes = routes.set_taps(std::collections::BTreeMap::new());
    assert!(
        changes.contains(&Change::delete(key("2001:db8:9::", 48))),
        "{changes:?}"
    );
    assert!(
        changes.contains(&Change::set(
            key("10.0.0.0", 8),
            Value::Route(RouteAction::Gateways(vec![ip("10.9.0.2")]))
        )),
        "{changes:?}"
    );
}

/// The routes of a VRF with BGP come in the VRF's kernel table: they are ribd's
/// routes of that VRF, their gateways are found among that VRF's prefixes, and
/// they go when the VRF has no BGP any more.
#[test]
fn the_routes_of_a_vrf_s_table_are_that_vrf_s() {
    let of = |interface: &str, prefix: &str| Connected {
        interface: interface.into(),
        prefix: prefix.into(),
        link_local: "fe80::1".into(),
    };
    // red uses the default VRF's addresses over again.
    let vrfs = std::collections::BTreeMap::from([
        ("red".to_owned(), vec![of("r-red", "198.51.100.0/24")]),
        ("blue".to_owned(), Vec::new()),
    ]);
    let in_table = |vrf: &str, prefix: &str, gateway: &str| Route {
        table: ruster_config::vrf_table(vrf),
        ..route(true, prefix, 16, Kind::Unicast, &[gateway])
    };
    let key_in = |vrf: &str, prefix: &str| Key::Route {
        vrf: vrf.into(),
        prefix: ip(prefix),
        len: 16,
    };
    let mut routes = Routes::new();
    routes.set_connected(&connected());
    // Before the VRFs are known (zebra connected before confd's part came), a
    // route of red's table is not given.
    assert_eq!(
        routes.take(&in_table("red", "10.1.0.0", "198.51.100.10")),
        None
    );
    assert_eq!(routes.passed_over, 1);
    // zebra sends a route once: it was held, and is given now that red is known.
    assert_eq!(
        routes.set_vrfs(&vrfs),
        vec![Change::set(
            key_in("red", "10.1.0.0"),
            forward(&[("r-red", "198.51.100.10")])
        )]
    );
    // The same prefix in the default VRF and in blue is another route. blue has
    // no prefix the gateway is on: ribd resolves it.
    let default = routes.take(&route(
        true,
        "10.1.0.0",
        16,
        Kind::Unicast,
        &["198.51.100.10"],
    ));
    assert_eq!(
        default,
        Some(Change::set(
            key("10.1.0.0", 16),
            forward(&[("wan", "198.51.100.10")])
        ))
    );
    let blue = routes.take(&in_table("blue", "10.1.0.0", "198.51.100.10"));
    assert_eq!(
        blue,
        Some(Change::set(
            key_in("blue", "10.1.0.0"),
            Value::Route(RouteAction::Gateways(vec![ip("198.51.100.10")]))
        ))
    );
    assert_eq!(routes.len(), 3);
    // A delete in red's table takes only red's.
    let gone = Route {
        new: false,
        ..in_table("red", "10.1.0.0", "198.51.100.10")
    };
    assert_eq!(
        routes.take(&gone),
        Some(Change::delete(key_in("red", "10.1.0.0")))
    );
    routes.take(&in_table("red", "10.2.0.0", "198.51.100.10"));
    // red's prefix moves to another interface: its route is given again.
    let moved = std::collections::BTreeMap::from([
        ("red".to_owned(), vec![of("r-red2", "198.51.100.0/24")]),
        ("blue".to_owned(), Vec::new()),
    ]);
    assert_eq!(
        routes.set_vrfs(&moved),
        vec![Change::set(
            key_in("red", "10.2.0.0"),
            forward(&[("r-red2", "198.51.100.10")])
        )]
    );
    // Without BGP in red, its routes go and its table is passed over again; the
    // others stay.
    let only_blue = std::collections::BTreeMap::from([("blue".to_owned(), Vec::new())]);
    assert_eq!(
        routes.set_vrfs(&only_blue),
        vec![Change::delete(key_in("red", "10.2.0.0"))]
    );
    assert_eq!(routes.len(), 2);
    assert_eq!(
        routes.take(&in_table("red", "10.3.0.0", "198.51.100.10")),
        None
    );
    // Stale routes of every VRF are swept, each as its own VRF's; red's, which
    // ribd does not have, without a word.
    routes.mark_stale();
    let swept = routes.sweep();
    assert_eq!(swept.len(), 2, "{swept:?}");
    assert!(swept.contains(&Change::delete(key_in("blue", "10.1.0.0"))));
    assert!(swept.contains(&Change::delete(key("10.1.0.0", 16))));
}
