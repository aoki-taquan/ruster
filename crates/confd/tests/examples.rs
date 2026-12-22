//! The configurations in `examples/`: confd takes each, as written and in its lock
//! form, and those with a LAN do not leave it open over IPv6.

use std::path::Path;

use ruster_confd::file;

fn examples() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut found: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "toml"))
        .map(|path| {
            let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
            (name, std::fs::read_to_string(path).unwrap())
        })
        .collect();
    found.sort();
    found
}

#[test]
fn confd_takes_every_example() {
    let examples = examples();
    assert!(!examples.is_empty());
    for (name, text) in examples {
        let read = file::candidate(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let again = file::parse(&read.lock).unwrap_or_else(|e| panic!("{name}, lock: {e}"));
        assert_eq!(read.config, again, "{name}");
    }
}

/// With no firewall rule the outside reaches the LAN over IPv6.
#[test]
fn examples_with_a_lan_have_firewall_rules() {
    for (name, text) in examples() {
        let config = file::parse(&text).unwrap();
        if config.interfaces.iter().any(|i| i.name == "lan") {
            assert!(!config.firewall.is_empty(), "{name}");
        }
    }
}
