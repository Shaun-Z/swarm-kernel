//! H1-LIMITS 3b, by the verifier: an agent whose connection is closed for somebody else
//! just as it calls `message.send` (SPEC §8, §15.3, §15.15).

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{Value, json};
    use swarm_kernel_client::agent::Options;
    use swarm_kernel_client::texts;
    use swarm_kernel_client::tools::Tools;

    use super::common::Client;
    use super::common::mcp::Pair;

    fn tools(home: &std::path::Path, file: &std::path::Path) -> Tools {
        let mut options = Options::new(home.to_owned(), file.to_owned());
        options.call = Duration::from_secs(15);
        Tools::new(options, 16_384)
    }

    fn call(tools: &mut Tools, name: &str, input: Value) -> (Value, String, bool) {
        let got = tools
            .call(name, input.as_object().unwrap().clone())
            .unwrap();
        let v: Value = serde_json::from_str(&got.text).unwrap_or(Value::Null);
        (v, got.text, got.is_error)
    }

    /// An agent connection that the kernel closes because another agent needs its place:
    /// the agent's next `message.send` is stored exactly once and the tool says nothing of
    /// the closed connection.
    #[test]
    fn a_message_send_after_the_connection_is_closed_for_somebody_else_is_stored_once() {
        let mut w = Pair::new();
        let alice_file = w.file("alice");
        let bob_file = w.file("bob");
        let mut alice = tools(&w.home.path, &alice_file);

        // Alice opens her connection and rests for more than a second.
        let (v, raw, is_error) = call(&mut alice, "swarm_inbox", json!({}));
        assert!(!is_error, "{raw}");
        assert!(v.is_object(), "{raw}");

        // Fill every place that is not kept for operators, round-robin over operators that
        // already have three connections, so none of them takes a kept place.
        let ops: Vec<String> = (0..8)
            .map(|_| w.home.principal("operator", None).1)
            .collect();
        let mut held: Vec<Client> = Vec::new();
        let mut reached_busy = false;
        for round in 0..8 {
            for token in &ops {
                match Client::connect(&w.home, "operator", token) {
                    Ok(c) => held.push(c),
                    Err(e) => {
                        assert_eq!(e["code"], json!("busy"), "{e}");
                        assert!(
                            round >= 3,
                            "busy before the operators had places of their own"
                        );
                        reached_busy = true;
                        break;
                    }
                }
            }
            if reached_busy {
                break;
            }
        }
        assert!(reached_busy, "the authenticated places were never full");
        std::thread::sleep(Duration::from_millis(1_200));

        // Bob logs in for the first time and sends to Alice. His login needs Alice's place.
        let mut bob = tools(&w.home.path, &bob_file);
        let (sent, raw, is_error) = call(
            &mut bob,
            "swarm_send",
            json!({"to": "alice", "summary": "from bob", "body": "bob to alice"}),
        );
        assert!(!is_error, "{raw}");
        assert!(v_status(&sent), "{sent}");

        // Alice's connection is gone now, without a word to her client. Drop Bob's so that a
        // place is free again for Alice's retry.
        drop(bob);

        let (answer, raw, is_error) = call(
            &mut alice,
            "swarm_send",
            json!({"to": "bob", "summary": "from alice", "body": "alice to bob"}),
        );
        assert!(!is_error, "the agent heard of the closed connection: {raw}");
        assert!(v_status(&answer), "{raw}");
        assert!(!raw.contains(texts::ENDED), "{raw}");

        // The message is in the ledger exactly once.
        let all = w.messages();
        let mine: Vec<&Value> = all
            .iter()
            .filter(|m| m["body"] == json!("alice to bob"))
            .collect();
        assert_eq!(mine.len(), 1, "{}", all.len());
        assert_eq!(mine[0]["body"], json!("alice to bob"));
        let bob_sent: Vec<&Value> = all
            .iter()
            .filter(|m| m["body"] == json!("bob to alice"))
            .collect();
        assert_eq!(bob_sent.len(), 1);
    }

    /// An operator with fewer than three connections finds a kept place when agents, drivers
    /// and observers hold every other place (SPEC §8 "Which connection finds a place").
    #[test]
    fn an_operator_finds_a_place_when_agents_drivers_and_observers_fill_the_cap() {
        let mut w = Pair::new();
        let ops_pair = w.op_id.clone();
        let mut held: Vec<Client> = Vec::new();

        // Eight agents: two credentials of Alice, four connections each.
        for _ in 0..2 {
            let token = w.token("alice").0;
            for _ in 0..4 {
                held.push(Client::connect(&w.home, "session", &token).unwrap());
            }
        }

        // Fill the rest of the 60 places that are not kept for operators.
        let fillers: Vec<String> = (0..8)
            .map(|_| w.home.principal("operator", None).1)
            .collect();
        let mut full = false;
        'fill: for _ in 0..8 {
            for token in &fillers {
                match Client::connect(&w.home, "operator", token) {
                    Ok(c) => held.push(c),
                    Err(e) => {
                        assert_eq!(e["code"], json!("busy"), "{e}");
                        full = true;
                        break 'fill;
                    }
                }
            }
        }
        assert!(full, "the places were never full");

        // Three connections of one operator use the kept places. A fourth is `busy`: the
        // kept places are only for operators with fewer than three connections.
        let (first, first_token) = w.home.principal("operator", None);
        let mut op: Vec<Client> = Vec::new();
        for i in 0..3 {
            match Client::connect(&w.home, "operator", &first_token) {
                Ok(c) => op.push(c),
                Err(e) => panic!("kept connection {i} for {first}: {e}"),
            }
        }
        let refused = Client::connect(&w.home, "operator", &first_token)
            .err()
            .unwrap();
        assert_eq!(refused["code"], json!("busy"), "{refused}");

        // A different operator with no connection takes the last kept place.
        let (_, token2) = w.home.principal("operator", None);
        let _other = Client::connect(&w.home, "operator", &token2).unwrap();

        // Once operators hold all four kept places, a further operator, driver and
        // observer are `busy` (agents stay at eight, so nobody is closed).
        let (_, third) = w.home.principal("operator", None);
        assert_eq!(
            Client::connect(&w.home, "operator", &third).err().unwrap()["code"],
            json!("busy")
        );
        let (_, driver_token) = w.home.principal("driver", Some(&ops_pair));
        assert_eq!(
            Client::connect(&w.home, "driver", &driver_token)
                .err()
                .unwrap()["code"],
            json!("busy")
        );
        let (_, observer_token) = w.home.principal("observer", Some(&ops_pair));
        assert_eq!(
            Client::connect_at(&w.home, "observer", &observer_token, "0.4")
                .err()
                .unwrap()["code"],
            json!("busy")
        );
        // The operator that holds the kept places still works.
        assert!(op[0].call("swarm.list", json!({})).is_ok());
    }

    fn v_status(v: &Value) -> bool {
        [texts::STORED, texts::STORED_UNTIL, texts::STORED_EARLIER]
            .contains(&v["status"].as_str().unwrap_or(""))
    }
}
