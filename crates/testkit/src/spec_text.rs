//! The tables of the specification, for the tests that compare them with the kernel.

pub const SPEC: &str = include_str!("../../../protocol/SPEC.md");

/// The cells of the table below the line that begins with `header`, which has `rows` rows. The
/// number is fixed, so that no other heading and no other format makes a test of nothing.
#[track_caller]
pub fn table(header: &str, rows: usize) -> Vec<Vec<&'static str>> {
    let mut parts = SPEC.split(header);
    let below = parts.nth(1).expect("the table is there");
    assert!(parts.next().is_none(), "one table: {header}");
    let all: Vec<Vec<_>> = below
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| l.trim_matches('|').split(" | ").map(str::trim).collect())
        .collect();
    assert_eq!(all.len(), rows, "the rows of {header}");
    all
}

/// The code words of a cell.
pub fn codes(cell: &str) -> Vec<&str> {
    cell.split('`').skip(1).step_by(2).collect()
}

/// `text` without what stands in brackets.
pub fn outside(text: &str) -> String {
    let mut depth = 0_u32;
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}
