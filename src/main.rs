//! The idp binary: reads the environment, opens the data directory, serves until SIGTERM or Ctrl-C.
//! Plain HTTP on 8080 (the mesh: `/ready`, `/internal/*`; everything in local development) and, where the
//! profile has TLS (qa, prod), HTTPS on 8443 with certificates the node issues itself.

use std::time::Duration;

use anyhow::{Context, Result};
use idp::config::Config;
use idp::edition::Edition;
use idp::mail::Mailer;
use idp::web::{self, App};
use idp::{node, tls};

/// How long queued delegation mails get to go out once the servers have stopped.
const MAIL_DRAIN_GRACE: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> Result<()> {
    let vars: std::collections::HashMap<String, String> = std::env::vars().collect();
    idp::logging::init(Config::is_deployed(&vars));
    tracing::info!("idp {}, edition {}", env!("CARGO_PKG_VERSION"), Edition::BUILT.as_str());
    Edition::BUILT.ensure_profiles_allowed(vars.get("SPRING_PROFILES_ACTIVE").map_or("", String::as_str))?;
    let cfg = Config::from_vars(&vars)?;
    let listen = cfg.listen;
    let mailer = Mailer::from_config(cfg.smtp.as_ref())?;
    let app = App::start(cfg, mailer)?;
    let _background = idp::jobs::spawn_all(&app)?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!("idp listening on {listen}, data in {}", app.cfg.data_dir.display());
    node::start_reconciler(app.clone());
    let secure = serve_tls(&app)?;
    web::serve(app.clone(), listener, shutdown_signal()).await?;
    let secure = match secure {
        Some(server) => server.await.context("TLS server task failed")?,
        None => Ok(()),
    };
    app.mail.queue().close(MAIL_DRAIN_GRACE).await;
    secure
}

/// The second listener, when the profile terminates TLS in-process: starts issuance and serves the same
/// application on the TLS port.
fn serve_tls(app: &web::AppState) -> Result<Option<tokio::task::JoinHandle<Result<()>>>> {
    let (Some(core), Some(cfg)) = (&app.tls, &app.cfg.tls) else {
        return Ok(None);
    };
    let address = std::net::SocketAddr::from(([0, 0, 0, 0], cfg.port));
    let listener = std::net::TcpListener::bind(address).with_context(|| format!("binding {address}"))?;
    core.start();
    tracing::info!("idp terminating TLS on {address}");
    let router = web::router(app.clone());
    Ok(Some(tokio::spawn(tls::serve(
        core.clone(),
        router,
        listener,
        shutdown_signal(),
    ))))
}

async fn shutdown_signal() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("installing the SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
    tracing::info!("shutting down: finishing requests in flight");
}
