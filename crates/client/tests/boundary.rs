//! A client must not be able to open the ledger, and it needs no crate beyond those that the
//! kernel has.

#[cfg(test)]
mod tests {
    #[test]
    fn the_client_depends_on_neither_store_nor_server() {
        let manifest = include_str!("../Cargo.toml");
        let mut names: Vec<&str> = manifest
            .lines()
            .skip_while(|l| *l != "[dependencies]")
            .take_while(|l| *l != "[lints]")
            .filter(|l| !l.starts_with(['[', '#']))
            .filter_map(|l| l.split(['.', ' ']).next())
            .filter(|l| !l.is_empty())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "getrandom",
                "rustix",
                "serde",
                "serde_json",
                "sha2",
                "swarm-kernel-core",
                "swarm-kernel-proto",
                "zeroize"
            ]
        );
    }

    /// Only tests may use the MCP client of others (Lead #108).
    #[test]
    fn rmcp_is_in_no_program_that_ships() {
        let crates = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        let mut found = 0_usize;
        for dir in std::fs::read_dir(crates).unwrap() {
            let file = dir.unwrap().path().join("Cargo.toml");
            let Ok(manifest) = std::fs::read_to_string(&file) else {
                continue;
            };
            let mut section = "";
            for line in manifest.lines() {
                if line.starts_with('[') {
                    section = line;
                }
                if line.contains("rmcp") {
                    found = found.saturating_add(1);
                    assert!(section.contains("dev-dependencies"), "{}", file.display());
                }
            }
        }
        assert_eq!(found, 1);
    }
}
