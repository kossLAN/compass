use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use boringtun::noise::TunnResult;
use tokio::sync::Notify;

use super::table::Session;
use super::udp::Batch;
use super::{HANDSHAKE_INIT_LEN, Shared};

const TICK: Duration = Duration::from_millis(250);
const RATE_LIMIT_RESET: Duration = Duration::from_secs(1);
const FLOW_SWEEP: Duration = Duration::from_secs(30);
// boringtun's timers act on traffic at most 15s after it happened
const LINGER: Duration = Duration::from_secs(20);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

#[derive(Default)]
pub struct Activity {
    seen: AtomicBool,
    wake: Notify,
}

impl Activity {
    pub fn note(&self) {
        if !self.seen.swap(true, Ordering::AcqRel) {
            self.wake.notify_one();
        }
    }

    fn take(&self) -> bool {
        self.seen.swap(false, Ordering::AcqRel)
    }

    async fn wait(&self, deadline: Option<Instant>) {
        match deadline {
            Some(deadline) => {
                let _ = tokio::time::timeout_at(deadline.into(), self.wake.notified()).await;
            },
            None => self.wake.notified().await,
        }
    }
}

// boringtun stamps packet and handshake times from its last timer update, so catch it up
// before processing traffic that arrived while the timer task was asleep
pub fn catch_up(session: &mut Session, batch: &mut Batch) {
    let now = Instant::now();

    if now.duration_since(session.ticked) >= TICK {
        let _ = update(session, batch, now);
    }
}

#[expect(
    clippy::infinite_loop,
    reason = "the device aborts this task when it is deleted"
)]
pub async fn run(shared: Arc<Shared>) {
    let mut batch = Batch::default();
    let mut active_at = None;
    let mut reset_at = Instant::now();
    let mut swept_at = Instant::now();

    loop {
        let now = Instant::now();
        let table = shared.table.load();
        let expiry = table
            .peers()
            .filter_map(|peer| update(&mut peer.session(), &mut batch, now))
            .min();

        if shared.activity.take() || !batch.is_empty() {
            active_at = Some(now);
        }

        shared.sockets.send(&batch).await;
        batch.clear();

        if active_at.is_none_or(|at| now.duration_since(at) >= LINGER) {
            shared.activity.wait(expiry).await;
            continue;
        }

        if now.duration_since(reset_at) >= RATE_LIMIT_RESET {
            shared.rate_limiter.reset_count();
            reset_at = now;
        }

        if now.duration_since(swept_at) >= FLOW_SWEEP {
            shared.filter.expire();
            swept_at = now;
        }

        tokio::time::sleep(TICK).await;
    }
}

// boringtun only drops expired keys when its timers run, so idle sessions still need a tick then
fn update(session: &mut Session, batch: &mut Batch, now: Instant) -> Option<Instant> {
    session.ticked = now;

    if let TunnResult::WriteToNetwork(datagram) =
        session.tunn.update_timers(batch.spare(HANDSHAKE_INIT_LEN))
        && let Some(endpoint) = session.endpoint
    {
        let len = datagram.len();
        batch.commit(endpoint, len);
    }

    if let Some(since) = session.tunn.time_since_last_handshake() {
        session.established = now.checked_sub(since);
    }

    let established = session.established?;
    [REJECT_AFTER_TIME, REJECT_AFTER_TIME * 3]
        .into_iter()
        .map(|after| established + after + TICK)
        .find(|at| *at > now)
}
