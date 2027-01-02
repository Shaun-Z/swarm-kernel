//! Makes invisible text visible. Whoever watches an agent has to see what the model reads, so
//! control, format and other invisible characters go out as `\uXXXX` (decision T4).

use std::fmt::Write as _;

/// Characters that have no shape of their own: Unicode categories Cc, Cf, Zl and Zp, and what
/// Unicode calls `Default_Ignorable_Code_Point`. Also variation selectors, which can carry a
/// whole text that nobody sees.
const INVISIBLE: [(u32, u32); 34] = [
    (0x00, 0x1F),
    (0x7F, 0x9F),
    (0xAD, 0xAD),
    (0x34F, 0x34F),
    (0x600, 0x605),
    (0x61C, 0x61C),
    (0x6DD, 0x6DD),
    (0x70F, 0x70F),
    (0x890, 0x891),
    (0x8E2, 0x8E2),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
    // Private use and what is no character: no font has to show them.
    (0xE000, 0xF8FF),
    (0xFDD0, 0xFDEF),
    (0xFFFE, 0xFFFF),
    (0x1FFFE, 0x1FFFF),
    (0xF0000, 0xFFFFF),
    (0x100000, 0x10FFFF),
    (0x2065, 0x2065),
];

pub fn is_invisible(c: char) -> bool {
    let c = u32::from(c);
    INVISIBLE.iter().any(|&(from, to)| (from..=to).contains(&c))
}

/// JSON text with every invisible character escaped. In JSON text they stand only inside
/// strings, so the result is JSON with the same meaning.
pub fn json(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_invisible(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                // Writing to a string cannot fail.
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The bytes that `c` takes in a string of [`json`].
pub fn cost(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        _ if is_invisible(c) => c.len_utf16().saturating_mul(6),
        _ => c.len_utf8(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_keeps_its_meaning_and_its_cost_is_known() {
        let mut all = String::new();
        for c in (0..=0x10_FFFF).filter_map(char::from_u32) {
            let out = json(&serde_json::to_string(&c).unwrap());
            assert_eq!(serde_json::from_str::<char>(&out).unwrap(), c);
            assert_eq!(out.len().saturating_sub(2), cost(c), "{c:?}");
            assert!(!out.chars().any(is_invisible), "{c:?}");
            if u32::from(c) < 0x3000 {
                all.push(c);
            }
        }
        let out = json(&serde_json::to_string(&all).unwrap());
        assert_eq!(serde_json::from_str::<String>(&out).unwrap(), all);
    }

    #[test]
    fn what_a_person_reads_stays_readable() {
        for text in ["plain", "é ü ß", "漢字 かな 한글", "🙂", "a — b"] {
            assert_eq!(json(text), text);
        }
        assert_eq!(json("a\u{202e}b\u{e0041}"), "a\\u202eb\\udb40\\udc41");
    }
}
