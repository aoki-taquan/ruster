//! `ruster.toml` to the lock form.

use ruster_config::{parse_lock, resolve, FirewallOutside, Kind, Target, ICMP_ERRORS};

const FILE: &str = r#"
[[interface]]
name = "lan"
mac = "02:00:00:00:00:01"
ipv4 = "192.0.2.1/24"
ipv6 = ["2001:db8:1::1/64"]

[[interface]]
name = "wan"
mac = "02:00:00:00:00:02"
mtu = 1400
enabled = false

[[interface]]
name = "lan.10"
parent = "lan"
vlan = 10

[[interface]]
name = "ppp"
pppoe = { parent = "lan.10", source = "pppoe-wan" }

[[interface]]
name = "ds1"
tunnel = { local = "2001:db8:1::1", remote = "2001:db8:ff::1" }

[[interface]]
name = "ds2"
vrf = "red"
tunnel = { local = "2001:db8:1::1", remote = "2001:db8:ff::2" }

[[interface]]
name = "ds3"
tunnel = { local = "2001:db8:1::1", remote = "2001:db8:ff::3" }

[[route]]
prefix = "0.0.0.0/0"
interface = "wan"
via = "198.51.100.1"

[[route]]
vrf = "red"
prefix = "0.0.0.0/0"
lookup-vrf = "default"

[[route]]
prefix = "10.0.0.0/8"
action = "reject"

[[firewall]]
action = "accept"
protocol = "udp"
ingress = "lan"
destination-ports = "53"

[icmp-errors]
ipv6-burst = 5

[nat]
inside = "lan"
outside = "wan"

[map-e]
interface = "map"
inside = "lan"
prefix = "2001:db8:12:3400::/56"
rule-ipv6 = "2001:db8::/40"
rule-ipv4 = "192.0.2.0/24"
ea-length = 16
br = "2001:db8:ffff::1"
"#;

#[test]
fn the_defaults_are_filled() {
    let lock = resolve(FILE).unwrap();
    assert_eq!(lock.version, 1);
    let at = |name: &str| lock.interface.iter().find(|i| i.name == name).unwrap();
    assert_eq!(
        (at("lan").mtu, at("lan").enabled, at("lan").vrf.as_str()),
        (1500, true, "default")
    );
    assert_eq!(at("lan").kind, Kind::Port);
    assert_eq!(
        (at("lan.10").mac.as_str(), at("lan.10").mtu),
        ("02:00:00:00:00:01", 1496)
    );
    assert_eq!(
        (at("ppp").mac.as_str(), at("ppp").mtu),
        ("02:00:00:00:00:01", 1488)
    );
    assert_eq!(
        (at("ds1").mac.as_str(), at("ds1").mtu),
        ("02:00:00:00:00:fe", 1460)
    );
    // The B4's address: the first tunnel of each VRF only.
    assert_eq!(at("ds1").ipv4, ["192.0.0.2/29"]);
    assert_eq!(at("ds2").ipv4, ["192.0.0.2/29"]);
    assert!(at("ds3").ipv4.is_empty());
    assert!(at("wan").ipv4.is_empty());
    assert_eq!(lock.route[0].vrf, "default");
    assert_eq!(
        lock.route[0].target,
        Target::Forward {
            interface: "wan".into(),
            via: vec!["198.51.100.1".into()]
        }
    );
    assert_eq!(lock.route[1].target, Target::LookupVrf("default".into()));
    assert_eq!(lock.route[2].target, Target::Reject);
    assert_eq!(lock.firewall[0].ingress, ["lan"]);
    assert!(lock.firewall[0].source.is_empty());
    assert_eq!(lock.firewall_filtering, "endpoint-independent");
    assert_eq!(lock.firewall_outside, FirewallOutside::Derive);
    assert_eq!(lock.icmp_errors.ipv6_burst, 5);
    assert_eq!(
        lock.icmp_errors.ipv4_interval_ms,
        ICMP_ERRORS.ipv4_interval_ms
    );
    assert_eq!(lock.nat[0].ports, "1024-32767");
    assert!(lock.nat[0].external.is_empty());
    assert!(lock.nat[0].ipv4_id_rate_limit);
    assert_eq!((lock.map_e[0].psid_offset, lock.map_e[0].mtu), (6, 1460));
}

#[test]
fn a_resolved_file_reads_back_the_same() {
    let lock = resolve(FILE).unwrap();
    let text = lock.to_text();
    assert_eq!(parse_lock(&text).unwrap(), lock, "{text}");
    let bare = resolve("").unwrap();
    assert_eq!(parse_lock(&bare.to_text()).unwrap(), bare);
    // A resolved lock is its own resolution.
    assert_eq!(
        resolve(&text).map_err(|_| ()),
        Err(()),
        "version is not ruster.toml"
    );
}

#[test]
fn what_a_default_needs_is_checked() {
    for (text, want) in [
        ("[[interface]]\nname = \"a\"\n", "mac is missing"),
        ("[[interface]]\nname = \"a\"\nvlan = 1\n", "give parent and vlan together"),
        (
            "[[interface]]\nname = \"a\"\nparent = \"b\"\nvlan = 1\n",
            "parent \"b\" must be an interface given before it",
        ),
        (
            "[[interface]]\nname = \"a\"\npppoe = { parent = \"b\", source = \"s\" }\n",
            "PPPoE parent \"b\" must be a port or VLAN",
        ),
        (
            "[[interface]]\nname = \"b\"\nmac = \"02:00:00:00:00:01\"\n\n[[interface]]\nname = \"a\"\npppoe = { parent = \"b\", source = \"s\" }\nipv4 = \"192.0.2.1/32\"\n",
            "comes from its source",
        ),
        ("[[route]]\nprefix = \"10.0.0.0/8\"\n", "give one of interface"),
        ("[[route]]\nprefix = \"10.0.0.0/8\"\naction = \"drop\"\n", "action must be"),
        (
            "[[route]]\nprefix = \"10.0.0.0/8\"\naction = \"discard\"\nvia = \"10.0.0.1\"\n",
            "a discard route has no",
        ),
    ] {
        let error = resolve(text).unwrap_err();
        assert!(error.contains(want), "{text}: {error}");
    }
}

/// The `ruster.toml` example in the crate's documentation.
#[test]
fn the_documented_example_is_resolved() {
    let source = include_str!("../src/lib.rs");
    let blocks: Vec<String> = source
        .split("//! ```toml\n")
        .skip(1)
        .map(|block| {
            block
                .lines()
                .take_while(|line| *line != "//! ```")
                .map(|line| line.strip_prefix("//!").unwrap().trim_start_matches(' '))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect();
    assert_eq!(blocks.len(), 2);
    resolve(&blocks[0]).unwrap();
}

const DNS_INTERFACES: &str = r#"
[[interface]]
name = "lan"
mac = "02:00:00:00:00:01"
ipv4 = "192.0.2.1/24"
ipv6 = ["fe80::1/64", "2001:db8:1::1/64"]

[[interface]]
name = "wan"
mac = "02:00:00:00:00:02"
ipv4 = "198.51.100.2/24"

[[interface]]
name = "red"
mac = "02:00:00:00:00:03"
ipv4 = "10.0.0.1/24"
vrf = "red"
"#;

#[test]
fn dns_answers_on_nat_s_inside_when_listen_is_left_out() {
    let text = format!(
        "{DNS_INTERFACES}\n[nat]\ninside = \"lan\"\noutside = \"wan\"\n\n[dns]\nupstream = [\"192.0.2.53\"]\n"
    );
    let lock = resolve(&text).unwrap();
    let dns = &lock.dns[0];
    assert_eq!(dns.listen, ["192.0.2.1", "2001:db8:1::1"], "no link-local");
    assert_eq!(dns.allow, ["192.0.2.0/24", "2001:db8:1::/64"]);
    assert_eq!(dns.upstream, ["192.0.2.53"]);
    assert!(dns.upstream_from.is_empty());
    assert_eq!(parse_lock(&lock.to_text()).unwrap(), lock);
}

#[test]
fn dns_listens_where_it_is_told() {
    let text = format!("{DNS_INTERFACES}\n[dns]\nlisten = [\"lan\", \"wan\"]\n");
    let dns = resolve(&text).unwrap().dns.remove(0);
    assert_eq!(dns.listen, ["192.0.2.1", "2001:db8:1::1", "198.51.100.2"]);
    assert_eq!(
        dns.allow,
        ["192.0.2.0/24", "2001:db8:1::/64", "198.51.100.0/24"]
    );
    assert!(dns.upstream.is_empty(), "it resolves from the root");
    assert!(resolve(DNS_INTERFACES).unwrap().dns.is_empty());
}

#[test]
fn dns_needs_somewhere_to_listen() {
    for (dns, error) in [
        ("[dns]\n", "give listen"),
        ("[dns]\nlisten = [\"nope\"]\n", "no such interface"),
        ("[dns]\nlisten = [\"red\"]\n", "default VRF"),
    ] {
        let error_text = resolve(&format!("{DNS_INTERFACES}\n{dns}")).unwrap_err();
        assert!(error_text.contains(error), "{dns}: {error_text}");
    }
}

#[test]
fn dhcp_takes_the_interface_s_address_and_options() {
    let text = format!(
        "{DNS_INTERFACES}\n[dns]\nlisten = [\"lan\"]\n\n[[dhcp]]\ninterface = \"lan\"\npool = \"192.0.2.100-192.0.2.199\"\n\n[[dhcp]]\ninterface = \"wan\"\npool = \"198.51.100.10-198.51.100.20\"\nlease-time = 600\nrouter = []\npunt-rate = 50\npunt-burst = 20\n"
    );
    let lock = resolve(&text).unwrap();
    let [lan, wan] = &lock.dhcp[..] else {
        panic!("{:?}", lock.dhcp)
    };
    assert_eq!(lan.mac, "02:00:00:00:00:01");
    assert_eq!(lan.address, "192.0.2.1/24");
    assert_eq!(lan.lease_time, ruster_config::DHCP_LEASE_TIME);
    assert_eq!(lan.router, ["192.0.2.1"]);
    assert_eq!(lan.dns, ["192.0.2.1"], "[dns] listens on lan");
    assert_eq!(wan.lease_time, 600);
    assert_eq!(
        (lan.punt_rate, lan.punt_burst),
        (
            ruster_config::DHCP_PUNT_RATE,
            ruster_config::DHCP_PUNT_BURST
        )
    );
    assert_eq!((wan.punt_rate, wan.punt_burst), (50, 20));
    assert!(wan.router.is_empty());
    assert!(wan.dns.is_empty(), "[dns] does not listen on wan");
    assert_eq!(parse_lock(&lock.to_text()).unwrap(), lock);
    assert!(resolve(DNS_INTERFACES).unwrap().dhcp.is_empty());
}

#[test]
fn dhcp_needs_an_interface_with_ipv4() {
    for (dhcp, error) in [
        ("interface = \"nope\"", "no such interface"),
        ("interface = \"ds\"", "no ipv4 address"),
    ] {
        let text = format!(
            "{DNS_INTERFACES}\n[[interface]]\nname = \"ds\"\nmac = \"02:00:00:00:00:04\"\n\n[[dhcp]]\n{dhcp}\npool = \"192.0.2.10-192.0.2.20\"\n"
        );
        let got = resolve(&text).unwrap_err();
        assert!(got.contains(error), "{dhcp}: {got}");
    }
}

#[test]
fn nat_forwards_resolve_with_their_port_as_the_host_s_when_left_out() {
    let text = format!(
        "{DNS_INTERFACES}\n[nat]\ninside = \"lan\"\noutside = \"wan\"\n\n[[nat.forward]]\nprotocol = \"tcp\"\nport = 443\nto = \"192.0.2.10\"\nto-port = 8443\n\n[[nat.forward]]\nprotocol = \"udp\"\nport = 53\nto = \"192.0.2.10\"\n"
    );
    let lock = resolve(&text).unwrap();
    let forward = &lock.nat[0].forward;
    assert_eq!(forward.len(), 2);
    assert_eq!(
        (
            forward[0].protocol.as_str(),
            forward[0].port,
            forward[0].to_port
        ),
        ("tcp", 443, 8443)
    );
    assert_eq!(
        (
            forward[1].protocol.as_str(),
            forward[1].port,
            forward[1].to_port
        ),
        ("udp", 53, 53)
    );
    assert_eq!(forward[1].to, "192.0.2.10");
    assert_eq!(parse_lock(&lock.to_text()).unwrap(), lock);
    // A lock form written before forwards were there has none.
    let without = format!("{DNS_INTERFACES}\n[nat]\ninside = \"lan\"\noutside = \"wan\"\n");
    let old = resolve(&without).unwrap().to_text();
    assert!(old.contains("forward = []\n"), "{old}");
    let old = old.replace("forward = []\n", "");
    assert!(parse_lock(&old).unwrap().nat[0].forward.is_empty());
    assert!(resolve(&format!("{text}colour = 1\n")).is_err());
}

#[test]
fn tcp_mss_is_written_out_and_an_older_lock_has_none() {
    use ruster_config::TcpMss;
    let text = format!("{DNS_INTERFACES}tcp-mss = 1400\n");
    let lock = resolve(&text).unwrap();
    let last = lock.interface.last().unwrap();
    assert_eq!(last.tcp_mss, TcpMss::Limit(1400));
    assert_eq!(lock.interface[0].tcp_mss, TcpMss::Off);
    let written = lock.to_text();
    assert!(written.contains("tcp-mss = 1400\n") && written.contains("tcp-mss = \"off\"\n"));
    assert_eq!(parse_lock(&written).unwrap(), lock);
    // A lock form written before the key was there: nothing is lowered.
    let old: String = written
        .lines()
        .filter(|line| !line.starts_with("tcp-mss"))
        .map(|line| format!("{line}\n"))
        .collect();
    let old = parse_lock(&old).unwrap();
    assert!(old.interface.iter().all(|i| i.tcp_mss == TcpMss::Off));
    assert!(resolve(&format!("{DNS_INTERFACES}tcp-mss = \"on\"\n")).is_err());
}
