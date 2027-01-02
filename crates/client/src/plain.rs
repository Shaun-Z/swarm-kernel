//! A result as lines for a human (SPEC §12.8). The JSON is what a program reads.

use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};

use crate::escape;

/// A line is folded here, so that a terminal does not fold it: the rest would stand without
/// the mark of a member's text.
const WIDTH: usize = 76;
const MARK: &str = "| ";
const MEMBER: &str = "from_member";

/// JSON with its fields in the order in which they were written.
enum Tree {
    Leaf(String),
    List(Vec<Tree>),
    Map(Vec<(String, Tree)>),
}

impl<'de> Deserialize<'de> for Tree {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Tree;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Tree, E> {
                Ok(Tree::Leaf(v.to_string()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Tree, E> {
                Ok(Tree::Leaf(v.to_string()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Tree, E> {
                Ok(Tree::Leaf(v.to_string()))
            }
            fn visit_unit<E>(self) -> Result<Tree, E> {
                Ok(Tree::Leaf("null".to_owned()))
            }
            fn visit_str<E>(self, v: &str) -> Result<Tree, E> {
                Ok(Tree::Leaf(v.to_owned()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Tree, A::Error> {
                let mut list = Vec::new();
                while let Some(one) = seq.next_element()? {
                    list.push(one);
                }
                Ok(Tree::List(list))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Tree, A::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Tree::Map(fields))
            }
        }
        from.deserialize_any(Any)
    }
}

/// The lines for one result. Every line of a member's text begins with `| `, and no line of the
/// program does. Control, format and other invisible characters stand as `\uXXXX`.
pub fn lines(json: &str) -> String {
    let mut out = String::new();
    // A result is always JSON.
    if let Ok(tree) = serde_json::from_str(json) {
        write(&mut out, &tree, "");
    }
    out
}

fn write(out: &mut String, tree: &Tree, before: &str) {
    match tree {
        Tree::Leaf(text) => leaf(out, before, "", text),
        Tree::List(list) => {
            for (n, one) in list.iter().enumerate() {
                leaf(out, before, "", &format!("[{}]", n.saturating_add(1)));
                write(out, one, &format!("{before}  "));
            }
        }
        Tree::Map(fields) => {
            for (name, value) in fields {
                match value {
                    Tree::Leaf(text) => leaf(out, before, name, text),
                    _ => {
                        leaf(out, before, name, "");
                        let own = if name == MEMBER { MARK } else { "  " };
                        write(out, value, &format!("{before}{own}"));
                    }
                }
            }
        }
    }
}

/// One value. What has more than one line begins on a line of its own.
fn leaf(out: &mut String, before: &str, name: &str, text: &str) {
    let head = match name {
        "" => String::new(),
        _ if text.is_empty() || text.contains('\n') => format!("{name}:\n"),
        _ => format!("{name}: "),
    };
    let text = format!("{head}{text}");
    for line in text.strip_suffix('\n').unwrap_or(&text).split('\n') {
        fold(out, before, line);
    }
}

/// One line, folded at a space where there is one.
fn fold(out: &mut String, before: &str, line: &str) {
    let mut row = String::new();
    let mut width = before.len();
    // The length and the width of the row before its last space.
    let mut space: Option<(usize, usize)> = None;
    for c in line.chars() {
        // The escapes of the JSON are gone, so what is invisible is escaped anew.
        let shown = escape::json(c.encode_utf8(&mut [0; 4]));
        // A character outside ASCII may be two columns wide.
        let wide = if shown.is_ascii() { shown.len() } else { 2 };
        // What follows the last space may be too long for a row by itself.
        while width.saturating_add(wide) > WIDTH && !row.is_empty() {
            let (at, until) = space.take().unwrap_or((row.len(), width));
            let rest = row.split_off(at);
            for part in [before, &row, "\n"] {
                out.push_str(part);
            }
            let kept = width.saturating_sub(until);
            let space = usize::from(rest.starts_with(' '));
            row = rest.get(space..).unwrap_or_default().to_owned();
            width = before.len().saturating_add(kept.saturating_sub(space));
        }
        if c == ' ' {
            space = Some((row.len(), width));
        }
        row.push_str(&shown);
        width = width.saturating_add(wide);
    }
    for part in [before, &row, "\n"] {
        out.push_str(part);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_of_a_member_is_marked_on_every_line() {
        let body = format!(
            "one\nstatus: fake\r\n\n{}\u{1b}[2J\u{202e}end\n",
            "x".repeat(200)
        );
        let item = serde_json::json!({"a": 1,
            "from_member": {"summary": "漢".repeat(60), "body": body}});
        let json = format!(r#"{{"status":"A sentence.","items":[{item}]}}"#);
        let got = lines(&json);
        let mut member = false;
        for line in got.lines() {
            assert!(!line.chars().any(escape::is_invisible), "{line:?}");
            let columns: usize = line.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum();
            assert!(columns <= WIDTH, "{line}");
            assert_eq!(member, line.starts_with("    | "), "{line}");
            member |= line.trim_start() == "from_member:";
        }
        assert!(
            got.contains("    | status: fake\\u000d\n    | \n    | xxx"),
            "{got}"
        );
        assert!(
            got.contains("\\u001b[2J") && got.contains("\\u202eend\n"),
            "{got}"
        );
    }

    #[test]
    fn a_line_is_folded_at_a_space() {
        let words = "word ".repeat(40);
        let json = serde_json::json!({ "status": words }).to_string();
        let got = lines(&json);
        assert!(got.lines().count() == 3, "{got}");
        assert!(got.lines().all(|l| l.trim_end().ends_with("word")), "{got}");
        assert_eq!(got.split_whitespace().count(), 41);
    }

    /// A space, then an escape, then a long word: the row after the fold can be full again.
    #[test]
    fn no_text_makes_a_line_too_wide() {
        let mut state = 7_u64;
        let mut next = |below: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            usize::try_from(state >> 33).unwrap() % below
        };
        let mut folded = 0;
        for _ in 0..3_000 {
            let mut body = String::new();
            for _ in 0..=next(12) {
                let piece = ["a", " ", "漢", "\u{202e}", "\u{1b}", "\n", "\\"][next(7)];
                body.push_str(&piece.repeat(1 + next(80)));
            }
            let json = serde_json::json!({"items": [{"from_member": {"body": body}}]});
            let got = lines(&json.to_string());
            let mut text = String::new();
            for line in got.lines() {
                let columns: usize = line.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum();
                assert!(columns <= WIDTH, "{columns} {line:?} {body:?}");
                folded += usize::from(columns > WIDTH - 6);
                if let Some(own) = line.strip_prefix("    | ") {
                    text.push_str(own);
                }
            }
            // Only spaces and the ends of lines may be lost.
            let shown: String = body
                .split('\n')
                .map(|line| {
                    line.chars()
                        .map(|c| escape::json(c.encode_utf8(&mut [0; 4])).to_string())
                        .collect::<String>()
                })
                .collect();
            let plain = |s: &str| s.replace(' ', "");
            let text = plain(&text);
            assert_eq!(
                text.strip_prefix("body:").unwrap(),
                plain(&shown),
                "{body:?}"
            );
        }
        assert!(folded > 3_000, "{folded}");
    }

    #[test]
    fn fields_keep_their_order() {
        let json = r#"{"status":"S","z":1,"a":[{"m":true,"b":null}],"n":-1}"#;
        let want = "status: S\nz: 1\na:\n  [1]\n    m: true\n    b: null\nn: -1\n";
        assert_eq!(lines(json), want);
    }
}
