//! The proleptic Gregorian calendar, as day counts.
//!
//! Years are counted from March, so that the leap day is the last day of its
//! year and month lengths follow one formula; 400 such years are always
//! 146,097 days.

const DAYS_PER_CYCLE: i64 = 146_097;
/// Days from 0000-03-01 to 1970-01-01.
const EPOCH: i64 = 719_468;

pub(super) struct Date {
    pub year: i64,
    /// 1 to 12.
    pub month: u8,
    /// 1 to 31.
    pub day: u8,
}

pub(super) fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

pub(super) fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The date `days` after 1970-01-01.
pub(super) fn date(days: i64) -> Date {
    let shifted = days + EPOCH;
    let cycle = shifted.div_euclid(DAYS_PER_CYCLE);
    let day = shifted.rem_euclid(DAYS_PER_CYCLE);
    // Take out the leap days, and every year has 365.
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let of_year = day - (365 * year + year / 4 - year / 100);
    // From March, the months run 31 30 31 30 31 twice and a bit: 153 days in five.
    let from_march = (5 * of_year + 2) / 153;
    let day = of_year - (153 * from_march + 2) / 5 + 1;
    let month = if from_march < 10 { from_march + 3 } else { from_march - 9 };
    Date { year: cycle * 400 + year + i64::from(month <= 2), month: month as u8, day: day as u8 }
}

/// Days from 1970-01-01 to a date.
pub(super) fn days(year: i64, month: u8, day: u8) -> i64 {
    let month = i64::from(month);
    let year = year - i64::from(month <= 2);
    let from_march = (month + 9) % 12;
    let of_cycle = year.rem_euclid(400);
    year.div_euclid(400) * DAYS_PER_CYCLE + of_cycle * 365 + of_cycle / 4 - of_cycle / 100
        + (153 * from_march + 2) / 5
        + i64::from(day)
        - 1
        - EPOCH
}

/// 0 for Sunday. 1970-01-01 was a Thursday.
pub(super) fn weekday(days: i64) -> u8 {
    (days + 4).rem_euclid(7) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_every_day() {
        let (mut year, mut month, mut day) = (-801i64, 1u8, 1u8);
        let first = days(year, month, day);
        for n in first..first + 4 * DAYS_PER_CYCLE {
            let d = date(n);
            assert_eq!((d.year, d.month, d.day), (year, month, day), "day {n}");
            assert_eq!(days(year, month, day), n);
            day += 1;
            if day > days_in_month(year, month) {
                (day, month) = (1, month + 1);
            }
            if month > 12 {
                (month, year) = (1, year + 1);
            }
        }
        assert_eq!(weekday(0), 4);
        assert_eq!(weekday(-5), 6);
    }
}
