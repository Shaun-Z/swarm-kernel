//! Runs every conformance vector in `kernel/protocol/vectors` that targets the kernel.
//! New vector files are discovered automatically; an empty or missing directory
//! passes. Run with `--nocapture` to see deferred and known-divergent vectors.

use swarm_kernel_testkit::vectors::{Verdict, run_all, vectors_dir};

#[test]
fn conformance_vectors() {
    let summary = run_all(&vectors_dir()).unwrap_or_else(|e| panic!("cannot load vectors: {e}"));
    println!("{summary}");
    let failures = summary.failures();
    assert!(
        failures.is_empty(),
        "{} vector(s) failed:\n{summary}",
        failures.len()
    );
    // Every executed vector really ran: a pass count of zero with vectors present would
    // mean the runner deferred everything.
    let present = !summary.results.is_empty();
    let passed = summary.count(|v| matches!(v, Verdict::Passed));
    assert!(!present || passed > 0, "vectors present but none executed");
}
