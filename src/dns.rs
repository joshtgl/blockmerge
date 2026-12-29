//! Allowlist addresses that come from DNS names.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::Deserialize;
use tokio::task::JoinSet;

use crate::config::{Config, ScheduleConfig};
use crate::schedule::parse_interval_duration;

/// Addresses by name, with the time each was last part of an answer.
pub type DnsState = BTreeMap<String, BTreeMap<IpAddr, DateTime<Utc>>>;

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);

/// How often names are looked up, and how long replaced addresses are kept.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    pub interval: String,
    pub grace_period: String,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            interval: "5m".to_string(),
            grace_period: "1h".to_string(),
        }
    }
}

impl DnsConfig {
    pub fn validate(&self) -> Result<(), Box<dyn std::error::Error>> {
        if parse_interval_duration(&self.interval)? < Duration::from_secs(1) {
            return Err("dns interval must be at least 1s".into());
        }
        self.grace()?;
        Ok(())
    }

    fn grace(&self) -> Result<chrono::Duration, Box<dyn std::error::Error>> {
        Ok(chrono::Duration::from_std(parse_interval_duration(
            &self.grace_period,
        )?)?)
    }

    /// The schedule on which daemons look names up between full refreshes.
    pub fn schedule(&self) -> ScheduleConfig {
        ScheduleConfig {
            interval: Some(self.interval.clone()),
            cron: None,
            run_on_startup: false,
        }
    }
}

/// Reject entries that can never resolve, which would otherwise only show up as failed lookups.
pub(crate) fn validate_name(name: &str) -> Result<(), String> {
    if name.parse::<IpAddr>().is_ok() || name.parse::<IpNet>().is_ok() {
        return Err(format!("'{name}' is an address; use net_list for it"));
    }
    let labels_are_valid = name.trim_end_matches('.').split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    });
    if name.len() > 253 || !labels_are_valid {
        return Err(format!("'{name}' is not a DNS name"));
    }
    Ok(())
}

/// Look up one name with the system resolver.
pub async fn lookup(name: String) -> Result<Vec<IpAddr>, String> {
    let answer = tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, 0)))
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|error| error.to_string())?;
    // Filtering resolvers answer 0.0.0.0 or :: for names they block.
    let addresses: Vec<_> = answer
        .map(|address| address.ip())
        .filter(|address| !address.is_unspecified())
        .collect();
    if addresses.is_empty() {
        Err("no usable addresses".to_string())
    } else {
        Ok(addresses)
    }
}

/// Look up every configured name and update `state`; `true` if any allowlisted address changed.
///
/// A failed lookup never removes an address. An address missing from a successful answer is kept
/// until it has been unseen for the grace period.
pub(crate) async fn refresh<F, Fut>(
    config: &Config,
    state: &mut DnsState,
    now: DateTime<Utc>,
    lookup: F,
) -> Result<bool, Box<dyn std::error::Error>>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<Vec<IpAddr>, String>> + Send + 'static,
{
    let grace = config.dns.grace()?;
    let names: BTreeSet<&String> = config
        .sources()
        .filter(|source| source.enabled)
        .flat_map(|source| source.dns_list.iter().flatten())
        .collect();
    let configured = state.len();
    state.retain(|name, _| names.contains(name));
    let mut changed = state.len() != configured;

    let mut lookups = JoinSet::new();
    for name in names {
        let answer = lookup(name.clone());
        let name = name.clone();
        lookups.spawn(async move { (name, answer.await) });
    }
    while let Some(finished) = lookups.join_next().await {
        let (name, answer) = finished?;
        match answer {
            Ok(addresses) => {
                let known = state.entry(name.clone()).or_default();
                let before: Vec<_> = known.keys().copied().collect();
                known.extend(addresses.into_iter().map(|address| (address, now)));
                known.retain(|_, seen| now.signed_duration_since(*seen) <= grace);
                if !known.keys().eq(before.iter()) {
                    changed = true;
                    println!("DNS name '{name}' now allows {}", list(known.keys()));
                }
            }
            Err(error) => match state.get(&name) {
                Some(known) => eprintln!(
                    "DNS lookup of '{name}' failed: {error}; still allowing {}",
                    list(known.keys())
                ),
                None => eprintln!(
                    "DNS lookup of '{name}' failed: {error}; no address is known, so it is not allowlisted"
                ),
            },
        }
    }
    Ok(changed)
}

fn list<'a>(addresses: impl Iterator<Item = &'a IpAddr>) -> String {
    addresses
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::ListType;
    use crate::test_support::inline_source;

    type Answers = &'static [(&'static str, &'static [&'static str])];

    fn config(names: &[&str]) -> Config {
        let mut source = inline_source("names", ListType::Allowlist, Vec::new());
        source.net_list = None;
        source.dns_list = Some(names.iter().map(ToString::to_string).collect());
        Config {
            allowlists: vec![source],
            ..toml::from_str("").unwrap()
        }
    }

    /// Names without an answer fail to resolve.
    async fn run(names: &[&str], state: &mut DnsState, minute: i64, answers: Answers) -> bool {
        let now = DateTime::from_timestamp(minute * 60, 0).unwrap();
        refresh(&config(names), state, now, |name| async move {
            answers
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, found)| found.iter().map(|ip| ip.parse().unwrap()).collect())
                .ok_or_else(|| "no answer".to_string())
        })
        .await
        .unwrap()
    }

    fn known(state: &DnsState, name: &str) -> Vec<String> {
        state[name].keys().map(ToString::to_string).collect()
    }

    #[tokio::test]
    async fn reports_only_real_changes() {
        let mut state = DnsState::new();
        let both: Answers = &[("a.test", &["192.0.2.1", "2001:db8::1"])];
        assert!(run(&["a.test"], &mut state, 0, both).await);
        assert_eq!(known(&state, "a.test"), ["192.0.2.1", "2001:db8::1"]);
        let reordered: Answers = &[("a.test", &["2001:db8::1", "192.0.2.1"])];
        assert!(!run(&["a.test"], &mut state, 5, reordered).await);
    }

    #[tokio::test]
    async fn keeps_replaced_addresses_for_the_grace_period() {
        let mut state = DnsState::new();
        run(&["a.test"], &mut state, 0, &[("a.test", &["192.0.2.1"])]).await;
        let moved: Answers = &[("a.test", &["192.0.2.2"])];
        assert!(run(&["a.test"], &mut state, 5, moved).await);
        assert!(!run(&["a.test"], &mut state, 60, moved).await);
        assert_eq!(known(&state, "a.test"), ["192.0.2.1", "192.0.2.2"]);
        assert!(run(&["a.test"], &mut state, 61, moved).await);
        assert_eq!(known(&state, "a.test"), ["192.0.2.2"]);
    }

    #[tokio::test]
    async fn failures_never_remove_addresses() {
        let mut state = DnsState::new();
        run(&["a.test"], &mut state, 0, &[("a.test", &["192.0.2.1"])]).await;
        assert!(!run(&["a.test"], &mut state, 100_000, &[]).await);
        assert_eq!(known(&state, "a.test"), ["192.0.2.1"]);
        assert!(!run(&["new.test"], &mut DnsState::new(), 0, &[]).await);
    }

    #[tokio::test]
    async fn forgets_names_that_are_no_longer_configured() {
        let mut state = DnsState::new();
        let answers: Answers = &[("a.test", &["192.0.2.1"]), ("b.test", &["192.0.2.2"])];
        run(&["a.test", "b.test"], &mut state, 0, answers).await;
        assert!(run(&["b.test"], &mut state, 5, answers).await);
        assert_eq!(state.keys().collect::<Vec<_>>(), ["b.test"]);
    }

    #[test]
    fn validates_names() {
        for name in [
            "vpn.example.com",
            "example.com.",
            "_x.example.com",
            "router",
        ] {
            validate_name(name).unwrap();
        }
        for name in [
            "",
            "*.example.com",
            "a..b",
            "192.0.2.1",
            "192.0.2.0/24",
            "http://a.b",
        ] {
            assert!(validate_name(name).is_err(), "{name}");
        }
    }
}
