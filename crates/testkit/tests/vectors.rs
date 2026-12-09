//! Runs every conformance vector in `kernel/protocol/vectors` that targets the kernel,
//! with the service layer on `MemoryStore` and again on `SqliteStore`. New vector
//! files are discovered automatically; an empty or missing directory passes. Run with
//! `--nocapture` to see deferred and known-divergent vectors.

#[cfg(test)]
mod tests {
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::FixtureStore;
    use swarm_kernel_testkit::store::MemoryStore;
    use swarm_kernel_testkit::vectors::{Verdict, run_all_with, vectors_dir};

    fn check<S: FixtureStore>(backend: &str) {
        let summary = run_all_with::<S>(&vectors_dir())
            .unwrap_or_else(|e| panic!("cannot load vectors: {e}"));
        println!("[{backend}] {summary}");
        let failures = summary.failures();
        assert!(
            failures.is_empty(),
            "[{backend}] {} vector(s) failed:\n{summary}",
            failures.len()
        );
        // Every executed vector really ran: a pass count of zero with vectors present would
        // mean the runner deferred everything.
        let present = !summary.results.is_empty();
        let passed = summary.count(|v| matches!(v, Verdict::Passed));
        assert!(!present || passed > 0, "vectors present but none executed");
    }

    #[test]
    fn conformance_vectors_memory_store() {
        check::<MemoryStore>("memory");
    }

    #[test]
    fn conformance_vectors_sqlite_store() {
        check::<SqliteStore>("sqlite");
    }
}
