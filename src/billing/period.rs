use crate::tenancy::Ts;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Period {
    pub starts_at: Ts,
    pub ends_at: Ts,
}

pub fn add_months(from: Ts, months: u32) -> Ts {
    from.plus_months(months)
}

pub fn period_at(anchor: Ts, now: Ts) -> Period {
    let first = anchor.timestamp().to_zoned(jiff::tz::TimeZone::UTC);
    let current = now.timestamp().to_zoned(jiff::tz::TimeZone::UTC);
    let elapsed = (i32::from(current.year()) - i32::from(first.year())) * 12
        + i32::from(current.month()) - i32::from(first.month());
    let mut months = elapsed.max(0) as u32;
    if add_months(anchor, months) > now {
        months = months.saturating_sub(1);
    }
    Period {
        starts_at: add_months(anchor, months),
        ends_at: add_months(anchor, months + 1),
    }
}

pub fn days_left(until: Ts, now: Ts) -> i64 {
    let nanos = until.timestamp().as_nanosecond() - now.timestamp().as_nanosecond();
    let day = 86_400_000_000_000i128;
    (nanos / day + i128::from(nanos % day > 0)) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(text: &str) -> Ts {
        Ts::parse(text).unwrap()
    }

    #[test]
    fn should_bill_on_the_same_day_each_month() {
        let anchor = at("2027-04-02T12:34:56.123456789Z");
        assert_eq!(add_months(anchor, 0), anchor);
        assert_eq!(add_months(anchor, 1), at("2027-05-02T12:34:56.123456789Z"));
        assert_eq!(add_months(anchor, 2), at("2027-06-02T12:34:56.123456789Z"));
        assert_eq!(add_months(anchor, 9), at("2028-01-02T12:34:56.123456789Z"));
    }

    #[test]
    fn should_use_the_last_day_when_the_month_is_short() {
        let anchor = at("2027-01-31T10:00:00Z");
        assert_eq!(add_months(anchor, 1), at("2027-02-28T10:00:00Z"));
        assert_eq!(add_months(anchor, 2), at("2027-03-31T10:00:00Z"));
        assert_eq!(add_months(anchor, 3), at("2027-04-30T10:00:00Z"));
    }

    #[test]
    fn should_return_to_the_31st_after_february() {
        let anchor = at("2027-01-31T10:00:00Z");
        let february = period_at(anchor, at("2027-03-15T00:00:00Z"));
        assert_eq!(february.starts_at, at("2027-02-28T10:00:00Z"));
        assert_eq!(february.ends_at, at("2027-03-31T10:00:00Z"));
        let march = period_at(anchor, at("2027-04-15T00:00:00Z"));
        assert_eq!(march.starts_at, at("2027-03-31T10:00:00Z"));
        assert_eq!(march.ends_at, at("2027-04-30T10:00:00Z"));
    }

    #[test]
    fn should_handle_a_leap_day_anchor() {
        let anchor = at("2028-02-29T18:30:00Z");
        assert_eq!(add_months(anchor, 12), at("2029-02-28T18:30:00Z"));
        assert_eq!(add_months(anchor, 48), at("2032-02-29T18:30:00Z"));
        assert_eq!(add_months(at("2028-01-31T18:30:00Z"), 1), anchor);
    }

    #[test]
    fn should_find_the_period_that_contains_a_moment() {
        let anchor = at("2027-04-02T12:00:00Z");
        let period = period_at(anchor, at("2027-06-01T23:59:59Z"));
        assert_eq!(period.starts_at, at("2027-05-02T12:00:00Z"));
        assert_eq!(period.ends_at, at("2027-06-02T12:00:00Z"));
        let future = period_at(anchor, at("2037-01-01T00:00:00Z"));
        assert_eq!(future.starts_at, at("2036-12-02T12:00:00Z"));
        assert_eq!(future.ends_at, at("2037-01-02T12:00:00Z"));
        let before = period_at(anchor, at("2027-03-01T00:00:00Z"));
        assert_eq!(before.starts_at, anchor);
        assert_eq!(before.ends_at, at("2027-05-02T12:00:00Z"));
    }

    #[test]
    fn should_start_a_new_period_exactly_at_its_first_second() {
        let anchor = at("2027-01-31T12:00:00.123456789Z");
        let boundary = at("2027-02-28T12:00:00.123456789Z");
        let before = period_at(anchor, boundary.minus(Duration::from_nanos(1)));
        let after = period_at(anchor, boundary);
        assert_eq!(before.starts_at, anchor);
        assert_eq!(before.ends_at, boundary);
        assert_eq!(after.starts_at, boundary);
        assert_eq!(after.ends_at, at("2027-03-31T12:00:00.123456789Z"));
    }

    #[test]
    fn should_round_days_left_up() {
        let now = at("2027-04-02T12:00:00Z");
        assert_eq!(days_left(now, now), 0);
        assert_eq!(days_left(now.plus(Duration::from_nanos(1)), now), 1);
        assert_eq!(days_left(now.plus(Duration::from_secs(86_400)), now), 1);
        assert_eq!(days_left(now.plus(Duration::from_secs(86_401)), now), 2);
        assert_eq!(days_left(now.minus(Duration::from_nanos(1)), now), 0);
        assert_eq!(days_left(now.minus(Duration::from_secs(86_400)), now), -1);
        assert_eq!(days_left(now.minus(Duration::from_secs(86_401)), now), -1);
    }
}
