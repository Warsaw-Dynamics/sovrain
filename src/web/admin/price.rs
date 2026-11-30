use crate::license::Variant;

pub const FREE_USERS: u64 = 10;

#[derive(Default)]
pub struct Price {
    pub rate: String,
    pub lines: Vec<(String, String)>,
}

impl Price {
    pub fn rate_only(variant: Variant) -> Price {
        Price { rate: dollars(per_user_month(variant)), lines: Vec::new() }
    }

    pub fn license(users: u64, term_months: Option<u32>) -> Price {
        let lines = term_months
            .map(|months| {
                let total = monthly(Variant::SelfHosted, users) * u64::from(months);
                vec![(format!("{} × {}", plural(users, "user"), plural(u64::from(months), "month")), format!("{} total", dollars(total)))]
            })
            .unwrap_or_default();
        Price { lines, ..Price::rate_only(Variant::SelfHosted) }
    }

    pub fn cloud(users: u64) -> Price {
        let lines = vec![(format!("{} now", plural(users, "user")), format!("{} a month", dollars(monthly(Variant::Cloud, users))))];
        Price { lines, ..Price::rate_only(Variant::Cloud) }
    }
}

fn per_user_month(variant: Variant) -> u64 {
    match variant {
        Variant::Cloud => 2,
        Variant::SelfHosted => 1,
    }
}

fn monthly(variant: Variant, users: u64) -> u64 {
    if users <= FREE_USERS { 0 } else { users * per_user_month(variant) }
}

fn plural(count: u64, noun: &str) -> String {
    if count == 1 { format!("1 {noun}") } else { format!("{count} {noun}s") }
}

pub fn dollars(amount: u64) -> String {
    let digits = amount.to_string();
    let mut grouped = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    format!("${grouped}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_charge_nothing_up_to_ten_users_and_every_user_from_the_eleventh() {
        // given
        let (ten, eleven) = (Price::license(10, Some(12)), Price::license(11, Some(12)));

        // when
        let lines = (ten.lines, eleven.lines);

        // then
        assert_eq!(lines.0, vec![("10 users × 12 months".to_owned(), "$0 total".to_owned())]);
        assert_eq!(lines.1, vec![("11 users × 12 months".to_owned(), "$132 total".to_owned())]);
    }

    #[test]
    fn should_charge_the_cloud_twice_the_self_hosted_rate() {
        // given
        let users = 25;

        // when
        let (cloud, self_hosted) = (Price::cloud(users), Price::license(users, None));

        // then
        assert_eq!((cloud.rate.as_str(), self_hosted.rate.as_str()), ("$2", "$1"));
        assert_eq!(cloud.lines, vec![("25 users now".to_owned(), "$50 a month".to_owned())]);
        assert!(self_hosted.lines.is_empty());
    }

    #[test]
    fn should_group_thousands_and_name_one_month_in_singular() {
        // given
        let price = Price::license(100_000, Some(1));

        // when
        let lines = price.lines;

        // then
        assert_eq!(lines, vec![("100000 users × 1 month".to_owned(), "$100,000 total".to_owned())]);
        assert_eq!((dollars(0), dollars(999), dollars(1_000), dollars(1_200_000)), ("$0".into(), "$999".into(), "$1,000".into(), "$1,200,000".into()));
    }
}
