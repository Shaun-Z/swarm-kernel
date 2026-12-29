//! H1-LIMITS 3b, by the verifier: the cost of an agent's login when one agent place is
//! free and the kernel has 1,000 or 5,000 Swarms that it does not serve (SPEC §8).
//! Run with `--ignored --nocapture`.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use rusqlite::Connection;
    use serde_json::json;
    use swarm_kernel_client::agent::Options;
    use swarm_kernel_client::tools::Tools;
    use swarm_kernel_core::ids::SwarmId;

    use super::common::Client;
    use super::common::mcp::Pair;

    fn tools(home: &std::path::Path, file: &std::path::Path) -> Tools {
        let mut options = Options::new(home.to_owned(), file.to_owned());
        options.call = Duration::from_secs(60);
        Tools::new(options, 16_384)
    }

    fn call(tools: &mut Tools, name: &str, input: serde_json::Value) -> (serde_json::Value, bool) {
        let got = tools
            .call(name, input.as_object().unwrap().clone())
            .unwrap();
        (
            serde_json::from_str(&got.text).unwrap_or_default(),
            got.is_error,
        )
    }

    fn measure(extra: i64) -> Duration {
        let mut w = Pair::new();
        let alice_file = w.file("alice");
        let bob_file = w.file("bob");
        let mut alice = tools(&w.home.path, &alice_file);
        let (v, error) = call(&mut alice, "swarm_inbox", json!({}));
        assert!(!error, "{v}");

        // Full the regular places, then free exactly one by closing one connection.
        let ops: Vec<String> = (0..8)
            .map(|_| w.home.principal("operator", None).1)
            .collect();
        let mut held: Vec<Client> = Vec::new();
        'fill: for _ in 0..8 {
            for token in &ops {
                match Client::connect(&w.home, "operator", token) {
                    Ok(c) => held.push(c),
                    Err(e) => {
                        assert_eq!(e["code"], json!("busy"), "{e}");
                        break 'fill;
                    }
                }
            }
        }
        held.pop().expect("at least one filler");
        std::thread::sleep(Duration::from_millis(300));

        // Swarms that the kernel lists and does not serve.
        let ledger = w.home.path.join("ledger.sqlite3");
        let db = Connection::open(&ledger).unwrap();
        let (project, team): (String, String) = db
            .query_row("SELECT project_id, team_id FROM swarms LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let tx = db.unchecked_transaction().unwrap();
        {
            let mut ins = tx
                .prepare("INSERT OR IGNORE INTO swarms (swarm_id, project_id, locator, team_id) VALUES (?1, ?2, ?3, ?4)")
                .unwrap();
            let mut authority = tx
                .prepare("INSERT OR IGNORE INTO swarm_authority (swarm_id, authority, driver_epoch, worker_generation, placement_revision, registered_at, lineage_revision, origin, created_title, created_placement) VALUES (?1, 'native', 0, 0, 0, 1, 0, 'registered', '', '')")
                .unwrap();
            let mut paseo = tx
                .prepare("INSERT OR IGNORE INTO paseo_swarms (swarm_id, native_mode, mode_revision, placement_project, placement_workspace, placed_by, registration_project, registration_workspace, registration_title, registration_revision) VALUES (?1, 'off', 1, '', '', '', '', '', '', 0)")
                .unwrap();
            for i in 0..extra {
                let id = SwarmId::from_u128(u128::try_from(i).unwrap().saturating_add(10_000))
                    .to_string();
                ins.execute(rusqlite::params![&id, project, format!("probe-{i}"), team])
                    .unwrap();
                if extra > 0 {
                    // A Swarm that Paseo serves: the kernel has its record and does not serve it.
                    authority.execute(rusqlite::params![&id]).unwrap();
                    paseo.execute(rusqlite::params![&id]).unwrap();
                }
            }
        }
        tx.commit().unwrap();
        let listed: i64 = db
            .query_row("SELECT COUNT(*) FROM swarms", [], |r| r.get(0))
            .unwrap();
        assert_eq!(listed, extra.saturating_add(1));

        // One agent place is free. Bob's login has to ask the Swarms that have none.
        let mut bob = tools(&w.home.path, &bob_file);
        let began = Instant::now();
        let (v, error) = call(&mut bob, "swarm_info", json!({}));
        let took = began.elapsed();
        assert!(!error, "bob: {v}");
        // Keep Alice and the fillers alive until after the measurement.
        drop(alice);
        drop(held);
        took
    }

    #[test]
    #[ignore = "a measurement"]
    fn login_beside_unserved_swarms() {
        for extra in [0_i64, 1_000, 5_000] {
            let ran = (0..3).map(|_| measure(extra)).collect::<Vec<_>>();
            println!(
                "UNSERVED {extra}: {ran:?} best={:?}",
                ran.iter().min().unwrap()
            );
        }
    }
}
