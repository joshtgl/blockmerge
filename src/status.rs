//! What the daemon last did, readable while a refresh holds its own state.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use tokio::sync::watch;

use crate::dns::DnsState;
use crate::generation::{RefreshContext, SourceRefreshOutcome};
use crate::output::RefreshTrigger;
use crate::state::{BlocklistStatus, GenerationStatus};

/// The state that the last refresh left.
#[derive(Debug, Clone, Default)]
pub struct Refreshed {
    pub sources: HashMap<String, BlocklistStatus>,
    pub dns: DnsState,
    pub outcomes: Vec<SourceRefreshOutcome>,
    pub last_generation: Option<GenerationStatus>,
}

#[derive(Debug, Clone, Default)]
pub struct Status {
    pub refreshed: Arc<Refreshed>,
    /// When the refresh that is running now started.
    pub running_since: Option<String>,
    /// When the last refresh of this process ended.
    pub finished_at: Option<String>,
    pub schedule_failed: bool,
    pub dns_failed: bool,
}

/// Publishes the status, so that readers never wait for a refresh.
#[derive(Debug)]
pub struct StatusBoard(watch::Sender<Status>);

impl StatusBoard {
    pub fn new(context: &RefreshContext) -> Self {
        Self(watch::Sender::new(Status {
            refreshed: snapshot(context),
            ..Status::default()
        }))
    }

    pub fn current(&self) -> Status {
        self.0.borrow().clone()
    }

    pub fn started(&self) {
        self.0
            .send_modify(|status| status.running_since = Some(Utc::now().to_rfc3339()));
    }

    /// Record how a refresh ended. `Ok(None)` means that it left the lists as they were.
    pub fn finished<T, E>(
        &self,
        trigger: RefreshTrigger,
        result: &Result<Option<T>, E>,
        context: &RefreshContext,
    ) {
        self.0.send_modify(|status| {
            status.refreshed = snapshot(context);
            status.running_since = None;
            status.finished_at = Some(Utc::now().to_rfc3339());
            match (trigger, result) {
                (_, Ok(Some(_))) => {
                    status.schedule_failed = false;
                    status.dns_failed = false;
                }
                // Finding no changed addresses does not make up for a failed full refresh.
                (RefreshTrigger::Dns, _) => status.dns_failed = result.is_err(),
                (RefreshTrigger::Schedule, _) => status.schedule_failed = result.is_err(),
            }
        });
    }
}

fn snapshot(context: &RefreshContext) -> Arc<Refreshed> {
    Arc::new(Refreshed {
        sources: context.state.sources.clone(),
        dns: context.state.dns.clone(),
        outcomes: context.outcomes.clone(),
        last_generation: context.state.last_generation.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResilienceConfig;
    use crate::state::StateFile;

    #[test]
    fn a_failure_lasts_until_a_refresh_makes_up_for_it() {
        let policy = ResilienceConfig::default().policy().unwrap();
        let context = RefreshContext::new(policy, StateFile::default(), "cache".into());
        let board = StatusBoard::new(&context);
        let failures = || {
            let status = board.current();
            (status.schedule_failed, status.dns_failed)
        };
        let finish = |trigger, result: Result<Option<()>, ()>| {
            board.started();
            assert!(board.current().running_since.is_some());
            board.finished(trigger, &result, &context);
            assert!(board.current().running_since.is_none());
        };
        use RefreshTrigger::{Dns, Schedule};

        finish(Schedule, Err(()));
        assert_eq!(failures(), (true, false));
        finish(Dns, Ok(None));
        assert_eq!(failures(), (true, false));
        finish(Dns, Err(()));
        assert_eq!(failures(), (true, true));
        finish(Dns, Ok(None));
        assert_eq!(failures(), (true, false));
        finish(Dns, Ok(Some(())));
        assert_eq!(failures(), (false, false));
    }
}
