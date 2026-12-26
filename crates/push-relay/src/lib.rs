//! Zero-metadata APNs push notification relay (`tycus-push`, `spec/push.md`).

pub mod apns;
pub mod config;
pub mod http;
pub mod ratelimit;
pub mod store;

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use tokio::sync::watch;

use crate::apns::{Http2ApnsClient, JwtProvider};
use crate::config::RunArgs;
use crate::http::{AppState, serve};
use crate::ratelimit::RateLimiter;
use crate::store::{IDLE_TTL_SECS, PushStore};

/// Interval between background 30-day idle token sweeps and rate-limiter prunes.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(3600);

/// Run the `tycus-push` relay server until `SIGINT` or `SIGTERM`.
pub async fn run_server(args: RunArgs) -> Result<()> {
    let config = args.validate()?;
    let store = Arc::new(PushStore::open(&args.db)?);
    let jwt = JwtProvider::from_key_file(
        &args.apns_key,
        args.apns_key_id.clone(),
        args.apns_team_id.clone(),
    )?;
    let apns = Arc::new(Http2ApnsClient::new(jwt, &args.apns_topic)?);
    let rate_limiter = Arc::new(RateLimiter::new());

    let state = Arc::new(AppState {
        config,
        store: Arc::clone(&store),
        rate_limiter: Arc::clone(&rate_limiter),
        apns,
    });

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Periodic hourly 30-day idle sweep + stale rate-limit bucket pruning.
    let sweep_store = Arc::clone(&store);
    let sweep_limiter = Arc::clone(&rate_limiter);
    let sweep_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(SWEEP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Run once on startup (after first tick) and then hourly.
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let now_secs = i64::try_from(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    )
                    .unwrap_or(0);
                    let cutoff = now_secs.saturating_sub(IDLE_TTL_SECS);
                    let store = Arc::clone(&sweep_store);
                    match tokio::task::spawn_blocking(move || store.sweep_idle(cutoff)).await {
                        Ok(Ok(n)) if n > 0 => {
                            eprintln!("tycus-push: swept {n} idle registration(s)");
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => eprintln!("tycus-push: idle sweep error: {e}"),
                        Err(e) => eprintln!("tycus-push: idle sweep task error: {e}"),
                    }
                    sweep_limiter.prune_stale(Instant::now());
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }
    });

    eprintln!(
        "tycus-push: listening on {} (public_url={}, topic={})",
        state.config.listen, state.config.public_url, args.apns_topic
    );

    let res = serve(state, wait_for_shutdown_signal()).await;
    let _ = shutdown_tx.send(true);
    let _ = sweep_handle.await;
    res
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
