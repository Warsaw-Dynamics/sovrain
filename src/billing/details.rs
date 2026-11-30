use std::fmt;

use crate::domain::accounts;

use super::countries::{COUNTRIES, EU};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentMethod {
    Card,
    Transfer,
}

impl PaymentMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::Transfer => "transfer",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "card" => Some(Self::Card),
            "transfer" => Some(Self::Transfer),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Details {
    pub payment_method: PaymentMethod,
    pub legal_name: String,
    pub tax_id: Option<String>,
    pub address: String,
    pub country: String,
    pub billing_email: String,
    pub purchase_order: Option<String>,
}

impl fmt::Debug for Details {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Details")
            .field("payment_method", &self.payment_method)
            .field("country", &self.country)
            .finish()
    }
}

#[derive(Clone)]
pub struct Form {
    pub payment_method: String,
    pub legal_name: String,
    pub tax_id: String,
    pub address: String,
    pub country: String,
    pub billing_email: String,
    pub purchase_order: String,
}

impl Form {
    pub fn of(details: &Details) -> Form {
        Form {
            payment_method: details.payment_method.as_str().into(),
            legal_name: details.legal_name.clone(),
            tax_id: details.tax_id.clone().unwrap_or_default(),
            address: details.address.clone(),
            country: details.country.clone(),
            billing_email: details.billing_email.clone(),
            purchase_order: details.purchase_order.clone().unwrap_or_default(),
        }
    }

    pub fn blank() -> Form {
        Form {
            payment_method: String::new(),
            legal_name: String::new(),
            tax_id: String::new(),
            address: String::new(),
            country: String::new(),
            billing_email: String::new(),
            purchase_order: String::new(),
        }
    }
}

#[derive(Debug)]
pub struct FieldError {
    pub field: &'static str,
    pub message: String,
}

pub fn country_name(code: &str) -> Option<&'static str> {
    COUNTRIES.iter().find(|(candidate, _)| *candidate == code).map(|(_, name)| *name)
}

fn printable(c: char) -> bool {
    !accounts::is_invisible(c) || c == ' '
}

pub fn parse(form: &Form) -> Result<Details, Vec<FieldError>> {
    let payment_method = PaymentMethod::parse(form.payment_method.trim());
    let legal_name = form.legal_name.trim();
    let tax_id = form.tax_id.trim().to_uppercase();
    let address = form.address.trim().replace("\r\n", "\n").replace('\r', "\n");
    let country = form.country.trim().to_uppercase();
    let billing_email = form.billing_email.trim();
    let purchase_order = form.purchase_order.trim();
    let mut errors = Vec::new();
    let mut require = |valid: bool, field, message: &str| {
        if !valid {
            errors.push(FieldError { field, message: message.to_string() });
        }
    };
    require(payment_method.is_some(), "paymentMethod", "Choose how you will pay: card or bank transfer.");
    require(
        (1..=200).contains(&legal_name.chars().count()) && legal_name.chars().all(printable),
        "legalName",
        "Enter the registered name of the company, up to 200 characters on one line.",
    );
    if !tax_id.is_empty() {
        if EU.contains(&country.as_str()) && tax_id.starts_with(&country) {
            require(false, "taxId", &format!("Enter the national number without the country prefix: drop the leading {country}."));
        } else {
            require(
                (5..=20).contains(&tax_id.len())
                    && tax_id.as_bytes()[0].is_ascii_alphanumeric()
                    && tax_id.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || b"+*.-".contains(&c)),
                "taxId",
                "Enter the tax id as 5 to 20 letters and digits, or leave it empty.",
            );
        }
    }
    require(
        (1..=500).contains(&address.chars().count()) && address.split('\n').count() <= 6,
        "address",
        "Enter the address above the country, up to 6 lines and 500 characters.",
    );
    require(country_name(&country).is_some(), "country", "Choose the country from the list.");
    require(accounts::email_validation_error(billing_email).is_none(), "billingEmail", "Enter the email address invoices should go to.");
    require(
        purchase_order.is_empty() || ((2..=64).contains(&purchase_order.chars().count()) && purchase_order.chars().all(printable)),
        "purchaseOrder",
        "Enter a purchase order of 2 to 64 characters, or leave it empty.",
    );
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Details {
        payment_method: payment_method.expect("validated payment method"),
        legal_name: legal_name.to_string(),
        tax_id: (!tax_id.is_empty()).then_some(tax_id),
        address,
        country,
        billing_email: billing_email.to_string(),
        purchase_order: (!purchase_order.is_empty()).then(|| purchase_order.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn polish() -> Form {
        Form {
            payment_method: "transfer".into(),
            legal_name: "Żabka sp. z o.o.".into(),
            tax_id: "1234567890".into(),
            address: "ul. Prosta 1\n00-001 Warszawa".into(),
            country: "PL".into(),
            billing_email: "billing@example.com".into(),
            purchase_order: "PO-123".into(),
        }
    }

    #[test]
    fn should_accept_a_polish_company() {
        let details = parse(&polish()).unwrap();
        assert_eq!(details.payment_method, PaymentMethod::Transfer);
        assert_eq!(details.legal_name, "Żabka sp. z o.o.");
        assert_eq!(details.tax_id.as_deref(), Some("1234567890"));
        assert_eq!(details.address, "ul. Prosta 1\n00-001 Warszawa");
        assert_eq!(details.country, "PL");
        assert_eq!(details.billing_email, "billing@example.com");
        assert_eq!(details.purchase_order.as_deref(), Some("PO-123"));
        assert_eq!(parse(&Form::of(&details)).unwrap(), details);
        assert_eq!(PaymentMethod::Card.as_str(), "card");
        assert_eq!(PaymentMethod::parse("card"), Some(PaymentMethod::Card));
        assert_eq!(PaymentMethod::Transfer.as_str(), "transfer");
        assert_eq!(PaymentMethod::parse("cash"), None);
        assert_eq!(country_name("PL"), Some("Poland"));
        let mut form = polish();
        form.payment_method = "card".into();
        form.legal_name = "Ż".repeat(200);
        form.billing_email = format!("{}@example.com", "a".repeat(242));
        let details = parse(&form).unwrap();
        assert_eq!(details.payment_method, PaymentMethod::Card);
        assert_eq!(details.legal_name, "Ż".repeat(200));
    }

    #[test]
    fn should_accept_a_company_without_a_tax_id() {
        let mut form = polish();
        form.tax_id = "  ".into();
        form.purchase_order.clear();
        let details = parse(&form).unwrap();
        assert_eq!(details.tax_id, None);
        assert_eq!(details.purchase_order, None);
    }

    #[test]
    fn should_report_every_missing_required_field_at_once() {
        let errors = parse(&Form::blank()).unwrap_err();
        let errors: Vec<_> = errors.iter().map(|e| (e.field, e.message.as_str())).collect();
        assert_eq!(errors, vec![
            ("paymentMethod", "Choose how you will pay: card or bank transfer."),
            ("legalName", "Enter the registered name of the company, up to 200 characters on one line."),
            ("address", "Enter the address above the country, up to 6 lines and 500 characters."),
            ("country", "Choose the country from the list."),
            ("billingEmail", "Enter the email address invoices should go to."),
        ]);
        for name in ["a".repeat(201), "Company\nName".into(), "Company\rName".into()] {
            let mut form = polish();
            form.legal_name = name;
            assert_eq!(parse(&form).unwrap_err()[0].field, "legalName");
        }
        for email in ["bad".into(), "a@b..com".into(), format!("{}@example.com", "a".repeat(243))] {
            let mut form = polish();
            form.billing_email = email;
            let errors = parse(&form).unwrap_err();
            assert_eq!(errors[0].field, "billingEmail");
            assert_eq!(errors[0].message, "Enter the email address invoices should go to.");
        }
    }

    #[test]
    fn should_refuse_a_tax_id_with_its_eu_country_prefix() {
        let mut form = polish();
        form.tax_id = "PL1234567890".into();
        let errors = parse(&form).unwrap_err();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, "taxId");
        assert_eq!(errors[0].message, "Enter the national number without the country prefix: drop the leading PL.");
    }

    #[test]
    fn should_keep_a_prefix_like_tax_id_outside_the_eu() {
        let mut form = polish();
        form.country = "US".into();
        form.tax_id = "US12345".into();
        assert_eq!(parse(&form).unwrap().tax_id.as_deref(), Some("US12345"));
    }

    #[test]
    fn should_upper_case_and_strip_the_tax_id() {
        let mut form = polish();
        form.tax_id = "  ab12+*.9-  ".into();
        assert_eq!(parse(&form).unwrap().tax_id.as_deref(), Some("AB12+*.9-"));
        for tax_id in ["1234", "123456789012345678901", "+1234", "AB 123", "AB_123"] {
            form.tax_id = tax_id.into();
            let errors = parse(&form).unwrap_err();
            assert_eq!(errors[0].field, "taxId");
            assert_eq!(errors[0].message, "Enter the tax id as 5 to 20 letters and digits, or leave it empty.");
        }
    }

    #[test]
    fn should_refuse_an_unknown_country() {
        let mut form = polish();
        form.country = "XX".into();
        let errors = parse(&form).unwrap_err();
        assert_eq!(errors[0].field, "country");
        assert_eq!(errors[0].message, "Choose the country from the list.");
        assert_eq!(country_name("XX"), None);
        assert_eq!(COUNTRIES.len(), 249);
        assert_eq!(EU.len(), 27);
        let codes: std::collections::HashSet<_> = COUNTRIES.iter().map(|(code, _)| *code).collect();
        assert_eq!(codes.len(), 249);
        assert!(EU.iter().all(|code| codes.contains(code)));
    }

    #[test]
    fn should_refuse_an_address_of_seven_lines() {
        let mut form = polish();
        for address in ["1\n2\n3\n4\n5\n6\n7".into(), "a".repeat(501)] {
            form.address = address;
            let errors = parse(&form).unwrap_err();
            assert_eq!(errors[0].field, "address");
            assert_eq!(errors[0].message, "Enter the address above the country, up to 6 lines and 500 characters.");
        }
        form.address = "1\r\n2\r\n3\r\n4\r\n5\r\n6".into();
        assert!(parse(&form).is_ok());
        form.address = "a".repeat(500);
        assert_eq!(parse(&form).unwrap().address, "a".repeat(500));
    }

    #[test]
    fn should_refuse_a_one_character_purchase_order() {
        let mut form = polish();
        for order in ["1".into(), "a".repeat(65), "AB\nCD".into(), "AB\tCD".into(), "AB\u{200B}CD".into()] {
            form.purchase_order = order;
            let errors = parse(&form).unwrap_err();
            assert_eq!(errors[0].field, "purchaseOrder");
            assert_eq!(errors[0].message, "Enter a purchase order of 2 to 64 characters, or leave it empty.");
        }
        for order in ["12".into(), "a".repeat(64)] {
            form.purchase_order = order.clone();
            assert_eq!(parse(&form).unwrap().purchase_order.as_deref(), Some(order.as_str()));
        }
    }

    #[test]
    fn should_not_print_the_contact_in_debug() {
        let details = parse(&polish()).unwrap();
        assert_eq!(format!("{details:?}"), "Details { payment_method: Transfer, country: \"PL\" }");
    }
}
