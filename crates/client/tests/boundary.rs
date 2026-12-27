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
}
