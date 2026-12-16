//! Calendar arithmetic for the two timestamps ONVIF needs, without a
//! date library: the camera's clock comes as separate numbers, and the
//! sign-in token carries the time as text.

/// Days from 1970-01-01 to the given date in the Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// The date `days` after 1970-01-01, as year, month and day.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let of_era = days.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

/// Seconds since 1970 for a date and time in UTC, or `None` for numbers
/// that are not a date.
pub fn unix(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> Option<i64> {
    let sane = (1970..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..=60).contains(&second);
    sane.then(|| days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Seconds since 1970 as `2003-07-16T01:24:32Z`.
pub fn text(unix: i64) -> String {
    let (year, month, day) = civil_from_days(unix.div_euclid(86_400));
    let of_day = unix.rem_euclid(86_400);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", of_day / 3600, of_day % 3600 / 60, of_day % 60)
}

/// The local clock, in seconds since 1970.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_convert_both_ways() {
        assert_eq!(unix(1970, 1, 1, 0, 0, 0), Some(0));
        // The example timestamp in the UsernameToken profile.
        assert_eq!(unix(2003, 7, 16, 1, 24, 32), Some(1_058_318_672));
        assert_eq!(text(1_058_318_672), "2003-07-16T01:24:32Z");
        // A leap day, and the last second of a year.
        assert_eq!(text(unix(2024, 2, 29, 23, 59, 59).unwrap()), "2024-02-29T23:59:59Z");
        assert_eq!(text(unix(2026, 12, 31, 23, 59, 59).unwrap() + 1), "2027-01-01T00:00:00Z");
        for stamp in [0, 951_782_400, 1_709_251_199, 1_797_379_200, 4_102_444_800] {
            let again = text(stamp);
            let part = |range: std::ops::Range<usize>| again[range].parse::<i64>().unwrap();
            assert_eq!(unix(part(0..4), part(5..7), part(8..10), part(11..13), part(14..16), part(17..19)), Some(stamp));
        }
    }

    #[test]
    fn nonsense_is_not_a_date() {
        assert_eq!(unix(0, 0, 0, 0, 0, 0), None);
        assert_eq!(unix(2026, 13, 1, 0, 0, 0), None);
        assert_eq!(unix(2026, 1, 1, 24, 0, 0), None);
    }
}
