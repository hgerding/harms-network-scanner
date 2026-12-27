//! Dates without a library: milliseconds since 1970, and RFC 3339 text in UTC for storage.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::sys;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Time(pub i64);

const DAY: i64 = 86_400_000;

impl Time {
    pub fn now() -> Self {
        Self(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64))
    }

    pub fn plus_minutes(self, minutes: u32) -> Self {
        Self(self.0 + minutes as i64 * 60_000)
    }

    /// `2026-12-27T09:05:00.000Z`. Always the same width, so text order is time order.
    pub fn stored(self) -> String {
        let (year, month, day) = date(self.0.div_euclid(DAY));
        let ms = self.0.rem_euclid(DAY);
        let (hour, minute, second) = (ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60);
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z", ms % 1000)
    }

    /// Reads only what `stored` writes.
    pub fn read(text: &str) -> Option<Self> {
        let part = |from: usize, to: usize| -> Option<i64> {
            let digits = text.get(from..to)?;
            digits.bytes().all(|b| b.is_ascii_digit()).then(|| digits.parse().ok())?
        };
        let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
        let ms = part(11, 13)? * 3_600_000 + part(14, 16)? * 60_000 + part(17, 19)? * 1000 + part(20, 23)?;
        let time = Self(days(year, month, day) * DAY + ms);
        // Writing it again catches impossible dates and wrong punctuation.
        (time.stored() == text).then_some(time)
    }

    /// Date and time on this computer's clock.
    pub fn local(self) -> String {
        match sys::local_time(self) {
            Some([year, month, day, hour, minute]) => format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}"),
            None => self.stored(),
        }
    }
}

/// Days since 1970 to a calendar date, by Howard Hinnant's `civil_from_days`.
fn date(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468; // count from 0000-03-01, so a leap day ends its year
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    (year + era * 400 + i64::from(month <= 2), month, day)
}

fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(Time(0).stored(), "1970-01-01T00:00:00.000Z");
        assert_eq!(Time(951_782_400_000).stored(), "2000-02-29T00:00:00.000Z");
        assert_eq!(Time(1_798_362_300_123).stored(), "2026-12-27T09:05:00.123Z");
    }

    #[test]
    fn every_day_for_centuries_reads_back() {
        for day in -10_000..200_000 {
            let time = Time(day * DAY + 12_345_678);
            assert_eq!(Time::read(&time.stored()), Some(time));
        }
        for bad in [
            "",
            "2026-02-30T00:00:00.000Z",
            "2026-13-01T00:00:00.000Z",
            "2026-12-27 09:05:00.000Z",
            "2026-12-27T24:00:00.000Z",
        ] {
            assert_eq!(Time::read(bad), None, "{bad}");
        }
    }
}
