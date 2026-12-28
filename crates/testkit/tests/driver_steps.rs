//! What a request of a driver costs with many Swarms, in steps of SQLite: their number is the
//! same on every machine. The requests go to the service itself, because the harness compares the
//! rows with the audit around each call, and that costs far more than the request.

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use serde_json::{Value, json};
    use swarm_kernel_proto::envelope::{Method, parse_params};
    use swarm_kernel_server::caller::ConnectionId;
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OPERATOR: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const DRIVER: &str = "drv_0123456789ABCDEFGHJKMNPQRS";

    /// The steps of an empty `driver.reconcile` and `driver.lease` of a driver that is attached to
    /// `many` empty Swarms.
    fn steps(many: usize) -> [u64; 2] {
        let digits = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let digit = |n: usize| char::from(digits[n % 32]);
        let swarms: Vec<String> = (0..many)
            .map(|n| {
                format!(
                    "swarm_{}{}{}3456789ABCDEFGHJKMNPQRS",
                    digit(n / 1024),
                    digit(n / 32),
                    digit(n)
                )
            })
            .collect();
        let mut fixture = json!({
            "clock": {"now_utc_ms": 1_700_000_000_000_u64},
            "principals": {
                "operator": {"kind": "operator", "id": OPERATOR, "scopes": swarms},
                "driver_a": {"kind": "driver", "id": DRIVER, "scopes": swarms,
                    "operator": OPERATOR, "capabilities": ["ack", "lifecycle"]}},
            "sessions": [],
            "authority": {}
        });
        for s in &swarms {
            fixture["authority"][s] =
                json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
        }
        let mut h = authority_harness::<SqliteStore>(&fixture).expect("harness");
        let driver = h.caller("driver_a").expect("driver").on(ConnectionId(1));
        let mut ask = |method: Method, params: &Value| {
            let params = params.as_object().expect("object").clone();
            let params = parse_params(method, params).expect("params");
            h.service
                .handle(&driver, method, params)
                .result
                .expect("answer")
        };
        for s in &swarms {
            let attach = json!({"swarm_id": s, "worker_generation": 1,
                "binding_kinds": ["test"], "operation_id": s});
            ask(Method::DriverAttach, &attach);
        }
        let empty = [
            (
                Method::DriverReconcile,
                json!({"sessions": [], "deliveries": []}),
            ),
            (Method::DriverLease, json!({"max": 1})),
        ];
        // The first requests may read what later ones know.
        for (method, params) in &empty {
            ask(*method, params);
        }
        let mut out = [0; 2];
        for ((method, params), steps) in empty.iter().zip(&mut out) {
            let count = h.service.store_mut().count_steps().expect("steps");
            let typed = parse_params(*method, params.as_object().expect("object").clone());
            let reply = h.service.handle(&driver, *method, typed.expect("params"));
            assert!(reply.result.is_ok(), "{method:?}");
            *steps = count.load(Ordering::Relaxed);
        }
        out
    }

    /// A driver that serves many Swarms asks this all the time: reconciling nothing costs the
    /// same with any number of them, and a lease that finds nothing no more for each Swarm.
    #[test]
    fn an_empty_request_of_a_driver_does_not_grow_with_the_square_of_the_swarms() {
        let [(few, few_steps), (many, many_steps)] = [32_u64, 128].map(|n| {
            let steps = steps(usize::try_from(n).expect("small"));
            println!(
                "{n} Swarms: driver.reconcile {}, driver.lease {}",
                steps[0], steps[1]
            );
            (n, steps)
        });
        assert_eq!(few_steps[0], many_steps[0], "driver.reconcile");
        assert!(few_steps[1] > few, "the lease looks at every Swarm");
        // With the square, four times the Swarms would take 16 times the steps.
        assert!(
            many_steps[1] * few <= few_steps[1] * many + few_steps[1] * few / 10,
            "driver.lease: {} steps for {few} Swarms, {} for {many}",
            few_steps[1],
            many_steps[1]
        );
    }
}
