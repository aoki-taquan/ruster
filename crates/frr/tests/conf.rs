//! FRR's configuration from the `frr` part, and the command that applies it.

use std::path::{Path, PathBuf};

use ruster_config::{frr_part, Bgp, BgpNeighbor, Connected, Frr};

/// The `frr` part with `bgp` and `connected`.
fn part_of(bgp: Option<&Bgp>, connected: &[Connected]) -> String {
    frr_part(&Frr {
        bgp: bgp.cloned(),
        connected: connected.to_vec(),
        ..Frr::default()
    })
}
use ruster_frr::conf::{Bridge, HEADER};

/// FRR's configuration for `bgp` and `connected`.
fn config(
    bgp: Option<&Bgp>,
    connected: &[Connected],
    include: &str,
    port: u16,
) -> Result<String, String> {
    let frr = Frr {
        bgp: bgp.cloned(),
        connected: connected.to_vec(),
        ..Frr::default()
    };
    ruster_frr::conf::config(&frr, include, port)
}

fn bgp() -> Bgp {
    Bgp {
        asn: 65001,
        router_id: "198.51.100.1".into(),
        networks: vec!["203.0.113.0/24".into(), "2001:db8:5::/48".into()],
        include: Vec::new(),
        neighbor: vec![
            BgpNeighbor {
                address: "198.51.100.10".into(),
                remote_as: 65002,
                description: vec!["the ISP".into()],
                evpn: false,
            },
            BgpNeighbor {
                address: "2001:db8:100::10".into(),
                remote_as: 65002,
                description: Vec::new(),
                evpn: false,
            },
        ],
        vrf: Vec::new(),
    }
}

fn connected() -> Vec<Connected> {
    [("198.51.100.0/24"), ("2001:db8:100::/64")]
        .into_iter()
        .map(|p| Connected {
            interface: "wan".into(),
            prefix: p.into(),
            link_local: "fe80::ff:fe00:2".into(),
        })
        .collect()
}

#[test]
fn the_configuration_has_fpm_the_policies_and_router_bgp() {
    let text = config(
        Some(&bgp()),
        &connected(),
        "route-map extra permit 10\n",
        2620,
    )
    .unwrap();
    let want = format!(
        "{HEADER}
fpm address 127.0.0.1
no fpm use-next-hop-groups
ip prefix-list ruster-out-v4 seq 5 permit 203.0.113.0/24
ipv6 prefix-list ruster-out-v6 seq 5 permit 2001:db8:5::/48
route-map ruster-in permit 10
 set ipv6 next-hop prefer-global
exit
route-map ruster-out permit 10
 match ip address prefix-list ruster-out-v4
exit
route-map ruster-out deny 100
exit
route-map ruster-out-v6-1 permit 10
 match ipv6 address prefix-list ruster-out-v6
 set ipv6 next-hop local fe80::ff:fe00:2
exit
route-map ruster-out-v6-1 deny 100
exit
router bgp 65001
 bgp router-id 198.51.100.1
 no bgp default ipv4-unicast
 no bgp network import-check
 neighbor 198.51.100.10 remote-as 65002
 neighbor 198.51.100.10 description the ISP
 neighbor 2001:db8:100::10 remote-as 65002
 address-family ipv4 unicast
  network 203.0.113.0/24
  neighbor 198.51.100.10 activate
  neighbor 198.51.100.10 route-map ruster-in in
  neighbor 198.51.100.10 route-map ruster-out out
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:5::/48
  neighbor 2001:db8:100::10 activate
  neighbor 2001:db8:100::10 route-map ruster-in in
  neighbor 2001:db8:100::10 route-map ruster-out-v6-1 out
 exit-address-family
exit
route-map extra permit 10
"
    );
    assert_eq!(text, want);
}

#[test]
fn without_bgp_only_fpm_is_set() {
    let text = config(None, &[], "", 9).unwrap();
    assert_eq!(
        text,
        format!("{HEADER}\nfpm address 127.0.0.1 port 9\nno fpm use-next-hop-groups\n")
    );
    // Without networks nothing is sent, and a family without either is left out.
    let mut quiet = bgp();
    quiet.networks.clear();
    quiet.neighbor.truncate(1);
    let text = config(Some(&quiet), &[], "log syslog", 9).unwrap();
    assert!(
        !text.contains("prefix-list") && !text.contains("ipv6 unicast"),
        "{text}"
    );
    assert!(text.contains("route-map ruster-out deny 100\n"));
    assert!(text.ends_with("exit\nlog syslog\n"), "{text}");
}

#[test]
fn values_that_would_break_the_file_are_refused() {
    for change in [
        |b: &mut Bgp| b.router_id = "1.2.3.4\nrouter bgp 1".into(),
        |b: &mut Bgp| b.networks = vec!["10.0.0.0/8 x".into()],
        |b: &mut Bgp| b.networks = vec!["10.0.0.0/33".into()],
        |b: &mut Bgp| b.neighbor[0].address = "10.0.0.1 remote-as 1".into(),
        |b: &mut Bgp| b.neighbor[0].description = vec!["a\nb".into()],
        |b: &mut Bgp| b.neighbor[0].description = vec![String::new()],
    ] {
        let mut b = bgp();
        change(&mut b);
        assert!(config(Some(&b), &connected(), "", 1).is_err(), "{b:?}");
    }
    // An IPv6 neighbor on no interface's prefix has no link-local for its next hop.
    assert!(config(Some(&bgp()), &connected()[..1], "", 1)
        .unwrap_err()
        .contains("no interface"));
    {}
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ruster-frr-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A command that records the file it was given, and fails while `broken` exists.
fn script(dir: &Path) -> Vec<String> {
    let path = dir.join("reload");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\necho \"$@\" >> {0}/ran\n[ -e {0}/broken ] && {{ echo broken on purpose; exit 1; }}\ncp \"$1\" {0}/applied\n",
            dir.display()
        ),
    )
    .unwrap();
    vec!["sh".into(), path.display().to_string()]
}

#[test]
fn the_bridge_writes_applies_and_puts_back() {
    let dir = dir("bridge");
    let file = dir.join("frr.conf");
    let include = dir.join("extra.conf");
    std::fs::write(&include, "hostname router\n").unwrap();
    let mut with_include = bgp();
    with_include.include = vec![include.display().to_string()];
    let connected = connected();
    let part = part_of(Some(&with_include), &connected);
    let mut bridge = Bridge::new(file.clone(), script(&dir), 2620);
    assert_eq!(bridge.take(&part).unwrap().connected, connected);
    let written = std::fs::read_to_string(&file).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640, "the include may hold passwords");
    assert!(written.ends_with("exit\nhostname router\n"), "{written}");
    assert_eq!(
        std::fs::read_to_string(dir.join("applied")).unwrap(),
        written
    );
    let ran = |dir: &Path| {
        std::fs::read_to_string(dir.join("ran"))
            .unwrap()
            .lines()
            .count()
    };
    assert_eq!(ran(&dir), 1);
    // The same part again runs nothing.
    bridge.take(&part).unwrap();
    assert_eq!(ran(&dir), 1);
    // A failing command puts the file before back and refuses.
    std::fs::write(dir.join("broken"), "").unwrap();
    let error = bridge.take(&part_of(None, &connected)).unwrap_err();
    assert!(
        error.contains("broken on purpose"),
        "said on stdout: {error}"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), written);
    assert_eq!(ran(&dir), 3, "the new file, and the one before again");
    std::fs::remove_file(dir.join("broken")).unwrap();
    // After a failure the same part runs the command again: FRR may be half done.
    bridge.take(&part).unwrap();
    assert_eq!(ran(&dir), 4);
    // An include that cannot be read refuses the part and changes nothing.
    std::fs::remove_file(&include).unwrap();
    let error = bridge.take(&part).unwrap_err();
    assert!(error.contains("include"), "{error}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), written);
    assert!(bridge.take("version = 1\n").is_err(), "not a whole part");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_new_bridge_runs_the_command_for_the_file_it_finds() {
    let dir = dir("start");
    let file = dir.join("frr.conf");
    let part = part_of(None, &[]);
    Bridge::new(file.clone(), script(&dir), 1)
        .take(&part)
        .unwrap();
    Bridge::new(file.clone(), script(&dir), 1)
        .take(&part)
        .unwrap();
    let ran = std::fs::read_to_string(dir.join("ran")).unwrap();
    assert_eq!(ran.lines().count(), 2, "{ran}");
    assert!(ran.contains(&file.display().to_string()));
    // No command: the file is only written.
    let other = dir.join("other.conf");
    Bridge::new(other.clone(), Vec::new(), 1)
        .take(&part)
        .unwrap();
    assert!(other.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn with_no_file_before_a_failure_goes_back_to_no_bgp() {
    let dir = dir("none-before");
    let file = dir.join("frr.conf");
    std::fs::write(dir.join("broken"), "").unwrap();
    let mut bridge = Bridge::new(file.clone(), script(&dir), 2620);
    assert!(bridge.take(&part_of(Some(&bgp()), &connected())).is_err());
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        config(None, &[], "", 2620).unwrap()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_check_shows_the_diff_with_passwords_hidden_and_writes_nothing() {
    let dir = dir("check");
    let file = dir.join("frr.conf");
    let include = dir.join("extra.conf");
    std::fs::write(&include, " neighbor 198.51.100.10 password secret1\n").unwrap();
    let mut with_include = bgp();
    with_include.include = vec![include.display().to_string()];
    let part = part_of(Some(&with_include), &connected());
    let bridge = Bridge::new(file.clone(), Vec::new(), 2620);
    let text = bridge.check(&part).unwrap();
    assert!(text.contains("+router bgp 65001"), "{text}");
    assert!(
        text.contains("+ neighbor 198.51.100.10 password (hidden, changed)"),
        "{text}"
    );
    assert!(!text.contains("secret1"), "{text}");
    assert!(!file.exists(), "a check writes nothing");
    std::fs::write(
        &file,
        config(
            Some(&with_include),
            &connected(),
            " neighbor 198.51.100.10 password secret2\n",
            2620,
        )
        .unwrap(),
    )
    .unwrap();
    // Only the password differs, and it is not shown.
    let text = bridge.check(&part).unwrap();
    assert!(
        text.contains("+ neighbor 198.51.100.10 password (hidden, changed)"),
        "{text}"
    );
    assert!(!text.contains("secret"), "{text}");
    std::fs::write(
        &file,
        config(
            Some(&with_include),
            &connected(),
            " neighbor 198.51.100.10 password secret1\n",
            2620,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(bridge.check(&part).unwrap(), "");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn isis_and_ospf_are_written_on_the_tap_devices() {
    use ruster_config::{Isis, IsisInterface, Ospf, OspfInterface};
    let ospf_on = |name: &str, network: &str, passive| OspfInterface {
        name: name.into(),
        area: "0.0.0.0".into(),
        cost: 20,
        network: network.into(),
        passive,
    };
    let frr = Frr {
        isis: Some(Isis {
            net: "49.0001.1921.6800.1001.00".into(),
            level: "level-2".into(),
            interface: vec![IsisInterface {
                name: "wan".into(),
                metric: 30,
                passive: false,
            }],
        }),
        ospf: Some(Ospf {
            router_id: "192.0.2.1".into(),
            interface: vec![
                ospf_on("wan", "point-to-point", false),
                ospf_on("lan", "broadcast", true),
            ],
        }),
        ospf6: Some(Ospf {
            router_id: "192.0.2.1".into(),
            interface: vec![ospf_on("wan", "broadcast", false)],
        }),
        connected: vec![Connected {
            interface: "wan".into(),
            prefix: "2001:db8:100::/64".into(),
            link_local: "fe80::ff:fe00:2".into(),
        }],
        ..Frr::default()
    };
    let text = ruster_frr::conf::config(&frr, "", 2620).unwrap();
    let want = format!(
        "{HEADER}
fpm address 127.0.0.1
no fpm use-next-hop-groups
interface rp-wan
 ip router isis ruster
 ipv6 router isis ruster
 isis metric 30
 ip ospf area 0.0.0.0
 ip ospf cost 20
 ip ospf network point-to-point
 ipv6 ospf6 area 0.0.0.0
 ipv6 ospf6 cost 20
 ipv6 ospf6 network broadcast
exit
interface rp-lan
 ip ospf area 0.0.0.0
 ip ospf cost 20
 ip ospf network broadcast
 ip ospf passive
exit
router isis ruster
 net 49.0001.1921.6800.1001.00
 is-type level-2-only
 metric-style wide
exit
router ospf
 ospf router-id 192.0.2.1
exit
router ospf6
 ospf6 router-id 192.0.2.1
exit
"
    );
    assert_eq!(text, want);
    let mut bad = frr.clone();
    bad.isis.as_mut().unwrap().net = "49.0001\nrouter bgp 1".into();
    assert!(ruster_frr::conf::config(&bad, "", 2620).is_err());
    let mut bad = frr;
    bad.ospf.as_mut().unwrap().interface[0].name = "a b".into();
    assert!(ruster_frr::conf::config(&bad, "", 2620).is_err());
}

#[test]
fn is_is_on_an_interface_without_ipv6_carries_ipv4_only_and_passive_forms_no_adjacency() {
    use ruster_config::{Isis, IsisInterface, Ospf, OspfInterface};
    // RFC 5308 section 1: IPv6 is carried on a circuit that has IPv6; "lan" has no
    // global IPv6 prefix here, so it gets `ip router isis` alone. A passive circuit
    // is announced without adjacencies (`isis passive`, `ipv6 ospf6 passive`).
    // RFC 5305 section 3 and RFC 5340 appendix C.3: the largest metric and cost.
    let frr = Frr {
        isis: Some(Isis {
            net: "49.0001.1921.6800.1001.00".into(),
            level: "level-1".into(),
            interface: vec![IsisInterface {
                name: "lan".into(),
                metric: 16_777_214,
                passive: true,
            }],
        }),
        ospf6: Some(Ospf {
            router_id: "192.0.2.1".into(),
            interface: vec![OspfInterface {
                name: "lan".into(),
                area: "0.0.0.1".into(),
                cost: 65_535,
                network: "point-to-point".into(),
                passive: true,
            }],
        }),
        connected: vec![Connected {
            interface: "lan".into(),
            prefix: "192.0.2.0/24".into(),
            link_local: "fe80::1".into(),
        }],
        ..Frr::default()
    };
    let text = ruster_frr::conf::config(&frr, "", 2620).unwrap();
    assert!(
        text.contains(
            "interface rp-lan
 ip router isis ruster
 isis metric 16777214
 isis passive
 ipv6 ospf6 area 0.0.0.1
 ipv6 ospf6 cost 65535
 ipv6 ospf6 network point-to-point
 ipv6 ospf6 passive
exit
router isis ruster
 net 49.0001.1921.6800.1001.00
 is-type level-1
 metric-style wide
exit
"
        ),
        "{text}"
    );
    assert!(!text.contains("ipv6 router isis"), "{text}");
}

/// BGP in a VRF is its own `router bgp … vrf` on the VRF's device, with its own
/// prefix lists and route maps, after the default VRF's.
#[test]
fn bgp_in_a_vrf_is_written_with_the_vrf_s_device() {
    let mut with_vrf = bgp();
    with_vrf.vrf.push(ruster_config::BgpVrf {
        name: "red".into(),
        asn: 65010,
        router_id: "10.9.0.1".into(),
        networks: vec!["10.9.0.0/24".into()],
        neighbor: vec![BgpNeighbor {
            address: "10.9.0.10".into(),
            remote_as: 65020,
            description: Vec::new(),
            evpn: false,
        }],
    });
    let plain = config(Some(&bgp()), &connected(), "", 2620).unwrap();
    let text = config(Some(&with_vrf), &connected(), "", 2620).unwrap();
    let red = text
        .strip_prefix(plain.as_str())
        .expect("the default VRF's stays as it is");
    assert_eq!(
        red,
        "ip prefix-list ruster-vrf-red-out-v4 seq 5 permit 10.9.0.0/24\n\
         route-map ruster-vrf-red-in permit 10\n set ipv6 next-hop prefer-global\nexit\n\
         route-map ruster-vrf-red-out permit 10\n match ip address prefix-list ruster-vrf-red-out-v4\nexit\n\
         route-map ruster-vrf-red-out deny 100\nexit\n\
         router bgp 65010 vrf vrf-red\n bgp router-id 10.9.0.1\n\
         \x20no bgp default ipv4-unicast\n no bgp network import-check\n\
         \x20neighbor 10.9.0.10 remote-as 65020\n\
         \x20address-family ipv4 unicast\n  network 10.9.0.0/24\n\
         \x20 neighbor 10.9.0.10 activate\n\
         \x20 neighbor 10.9.0.10 route-map ruster-vrf-red-in in\n\
         \x20 neighbor 10.9.0.10 route-map ruster-vrf-red-out out\n\
         \x20exit-address-family\nexit\n"
    );
    // A name that is not one of a VRF's device is refused, with the VRF's name.
    with_vrf.vrf[0].name = "red blue".into();
    let error = config(Some(&with_vrf), &connected(), "", 2620).unwrap_err();
    assert!(
        error.starts_with("bgp vrf \"red blue\": a VRF with BGP has a name of at most 11"),
        "{error}"
    );
}
