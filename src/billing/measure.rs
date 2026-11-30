use anyhow::{Context, Result, anyhow};

use crate::license::{Gate, State, Variant, service_start};
use crate::web::App;

use super::period::period_at;
use super::store;

pub async fn measure_all(app: &App) -> Result<()> {
    let Some(gate) = app.license.clone().filter(|gate| gate.variant() == Variant::Cloud) else {
        return Ok(());
    };
    let mut failed = Vec::new();
    for slug in app.tenancy.list_slugs()? {
        if let Err(error) = measure_organization(app, &gate, &slug).await {
            failed.push(format!("{slug}: {error:#}"));
        }
    }
    if failed.is_empty() {
        return Ok(());
    }
    Err(anyhow!("measuring the seats failed for {}", failed.join("; ")))
}

async fn measure_organization(app: &App, gate: &Gate, slug: &str) -> Result<()> {
    let (State::Active { .. } | State::Grace { .. }) = gate.state(app, slug).await? else {
        return Ok(());
    };
    let row = gate.row(app, slug).await?;
    let billing = gate.billing(app, slug).await?;
    let start = service_start(&row, &billing).with_context(|| format!("organization '{slug}' is billed but has no service start"))?;
    let period = period_at(start, app.now());
    let users = crate::web::seats::active_users(app, slug).await?;
    let seats = u32::try_from(users).with_context(|| format!("organization '{slug}' has {users} users, more than a period can store"))?;
    store::measure(app, slug, period.starts_at, period.ends_at, seats).await?;
    Ok(())
}
