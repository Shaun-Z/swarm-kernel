//! Kernel times as text.

/// `2026-12-26T09:30:00Z`. A time that no calendar here reaches stays a number.
pub fn utc(ms: u64) -> String {
    parts(ms).unwrap_or_else(|| format!("{ms} ms after 1970-01-01T00:00:00Z"))
}

fn parts(ms: u64) -> Option<String> {
    let seconds = ms.checked_div(1_000)?;
    let days = seconds.checked_div(86_400)?;
    let (h, m, s) = (
        seconds.checked_div(3_600)?.checked_rem(24)?,
        seconds.checked_div(60)?.checked_rem(60)?,
        seconds.checked_rem(60)?,
    );
    // Days since 0000-03-01, in eras of 400 years. A year begins in March here, so that a leap
    // day is the last day of one.
    let day = days.checked_add(719_468)?;
    let era = day.checked_div(146_097)?;
    let of_era = day.checked_rem(146_097)?;
    let leap = of_era
        .checked_div(1_460)?
        .checked_add(of_era.checked_div(146_096)?)?;
    let year_of_era = of_era
        .checked_add(of_era.checked_div(36_524)?)?
        .checked_sub(leap)?
        .checked_div(365)?;
    let before = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.checked_div(4)?)?
        .checked_sub(year_of_era.checked_div(100)?)?;
    let of_year = of_era.checked_sub(before)?;
    let from_march = of_year.checked_mul(5)?.checked_add(2)?.checked_div(153)?;
    let first = from_march
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?;
    let date = of_year.checked_sub(first)?.checked_add(1)?;
    let (month, next) = if from_march < 10 {
        (from_march.checked_add(3)?, 0)
    } else {
        (from_march.checked_sub(9)?, 1)
    };
    let year = era
        .checked_mul(400)?
        .checked_add(year_of_era)?
        .checked_add(next)?;
    (year <= 9_999).then(|| format!("{year:04}-{month:02}-{date:02}T{h:02}:{m:02}:{s:02}Z"))
}

#[cfg(test)]
mod tests {
    use super::utc;

    #[test]
    fn times_are_those_of_the_calendar() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_700_000_000, "2023-11-14T22:13:20Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
        ] {
            assert_eq!(utc(seconds * 1_000 + 999), text);
        }
        assert!(utc(u64::MAX).starts_with(&u64::MAX.to_string()));
    }
}
