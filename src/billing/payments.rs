use crate::tenancy::Ts;

pub trait Payments: Send + Sync {
    fn paid_through(&self, completed_at: Option<Ts>, now: Ts) -> Option<Ts>;
}

pub struct DetailsArePayment;

impl Payments for DetailsArePayment {
    fn paid_through(&self, completed_at: Option<Ts>, now: Ts) -> Option<Ts> {
        completed_at.map(|_| now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_treat_complete_details_as_paid_up_to_now() {
        // given
        let now = Ts::parse("2027-04-02T12:00:00Z").unwrap();
        let completed = Some(Ts::parse("2027-01-01T00:00:00Z").unwrap());
        // when
        let paid = DetailsArePayment.paid_through(completed, now);
        let unpaid = DetailsArePayment.paid_through(None, now);
        // then
        assert_eq!((paid, unpaid), (Some(now), None));
    }
}
