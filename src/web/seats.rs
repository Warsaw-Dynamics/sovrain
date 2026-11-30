use std::sync::Arc;

use anyhow::Result;

use crate::backup::{SeatHold, Seats};
use crate::tenancy::value;
use crate::web::{App, AppState};

pub const MORE_USERS: &str = "Need a license for more users before this one ends? Write to us at contact@warsawdynamics.com and we will help.";

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Room {
    pub licensed: u32,
    pub free: u64,
}

impl Room {
    pub fn fits(self, adding: usize) -> bool {
        u64::try_from(adding).is_ok_and(|adding| adding <= self.free)
    }

    pub fn is_full(self) -> bool {
        self.free == 0
    }

    pub fn message(self) -> String {
        format!("Your license covers {} users. {MORE_USERS}", self.licensed)
    }
}

pub async fn hold(app: &App) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    match app.license.as_ref() {
        Some(gate) => Some(gate.hold_seats().await),
        None => None,
    }
}

pub fn for_import(app: &AppState, slug: &str) -> Option<Seats> {
    app.license.as_ref()?;
    let (app, slug) = (Arc::clone(app), slug.to_string());
    Some(Arc::new(move || {
        let (app, slug) = (Arc::clone(&app), slug.clone());
        Box::pin(async move {
            let held = hold(&app).await;
            let free = licensed_users(&app, &slug).await?.map(|users| usize::try_from(users).unwrap_or(usize::MAX));
            Ok((Box::new(held) as SeatHold, free))
        })
    }))
}

pub async fn active_users(app: &App, slug: &str) -> Result<u64> {
    let Some(org) = app.tenancy.org(slug).await? else {
        return Ok(0);
    };
    let count: i64 = org.read(|db| value(db, "SELECT count(*) FROM users WHERE deleted_at IS NULL", [])).await?;
    Ok(u64::try_from(count).unwrap_or(0))
}

pub async fn room(app: &App, slug: &str) -> Result<Option<Room>> {
    let Some(licensed) = licensed_users(app, slug).await? else {
        return Ok(None);
    };
    let taken = active_users(app, slug).await?;
    Ok(Some(Room { licensed, free: u64::from(licensed).saturating_sub(taken) }))
}

async fn licensed_users(app: &App, slug: &str) -> Result<Option<u32>> {
    let Some(gate) = app.license.as_ref() else {
        return Ok(None);
    };
    match gate.state(app, slug).await? {
        crate::license::State::Trial { seats, .. }
        | crate::license::State::Active { seats, .. }
        | crate::license::State::Grace { seats, .. } => Ok(seats),
        _ => Ok(None),
    }
}
