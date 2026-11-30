use anyhow::{Context, Result};
use rusqlite::{Connection, Row, params};

use crate::tenancy::{self, FromRow, Ts};
use crate::web::App;

use super::details::{Details, PaymentMethod};

#[derive(Debug)]
pub struct Stored {
    pub details: Details,
    pub completed_at: Ts,
    pub updated_at: Ts,
    pub updated_by: String,
}

#[derive(Debug)]
pub struct Measured {
    pub starts_at: Ts,
    pub ends_at: Ts,
    pub seats: u32,
    pub measured_at: Ts,
}

impl FromRow for Measured {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Measured {
            starts_at: row.get(0)?,
            ends_at: row.get(1)?,
            seats: row.get(2)?,
            measured_at: row.get(3)?,
        })
    }
}

fn read(db: &Connection, slug: &str) -> Result<Option<Stored>> {
    let row = tenancy::one::<(String, String, Option<String>, String, String, String, Option<String>, Ts, Ts, String)>(
        db,
        "SELECT payment_method, legal_name, tax_id, address, country, billing_email, purchase_order,
         completed_at, updated_at, updated_by FROM organization_billing WHERE slug = ?1",
        [slug],
    )?;
    row.map(|(method, legal_name, tax_id, address, country, billing_email, purchase_order, completed_at, updated_at, updated_by)| {
        Ok(Stored {
            details: Details {
                payment_method: PaymentMethod::parse(&method).context("stored payment method is invalid")?,
                legal_name,
                tax_id,
                address,
                country,
                billing_email,
                purchase_order,
            },
            completed_at,
            updated_at,
            updated_by,
        })
    }).transpose()
}

pub async fn load(app: &App, slug: &str) -> Result<Option<Stored>> {
    let slug = slug.to_string();
    app.tenancy.node().read(move |db| read(db, &slug)).await
}

pub async fn save(app: &App, slug: &str, details: &Details, by: &str) -> Result<Stored> {
    let slug = slug.to_string();
    let details = details.clone();
    let by = by.to_string();
    let now = app.now();
    app.tenancy.node().write(move |tx| {
        tx.execute(
            "INSERT INTO organization_billing (slug, payment_method, legal_name, tax_id, address, country,
             billing_email, purchase_order, completed_at, updated_at, updated_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10)
             ON CONFLICT (slug) DO UPDATE SET payment_method = excluded.payment_method,
             legal_name = excluded.legal_name, tax_id = excluded.tax_id, address = excluded.address,
             country = excluded.country, billing_email = excluded.billing_email,
             purchase_order = excluded.purchase_order, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
            params![slug, details.payment_method.as_str(), details.legal_name, details.tax_id, details.address,
                details.country, details.billing_email, details.purchase_order, now, by],
        )?;
        read(tx, &slug)?.context("billing details just saved are missing")
    }).await
}

pub async fn measure(app: &App, slug: &str, starts_at: Ts, ends_at: Ts, seats: u32) -> Result<bool> {
    let slug = slug.to_string();
    let now = app.now();
    app.tenancy.node().write(move |tx| {
        Ok(tx.execute(
            "INSERT OR IGNORE INTO organization_billing_period (slug, starts_at, ends_at, seats, measured_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![slug, starts_at, ends_at, seats, now],
        )? == 1)
    }).await
}

pub async fn periods(app: &App, slug: &str, limit: usize) -> Result<Vec<Measured>> {
    let slug = slug.to_string();
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    app.tenancy.node().read(move |db| {
        tenancy::all(db,
            "SELECT starts_at, ends_at, seats, measured_at FROM organization_billing_period
             WHERE slug = ?1 ORDER BY starts_at DESC LIMIT ?2",
            params![slug, limit],
        )
    }).await
}
