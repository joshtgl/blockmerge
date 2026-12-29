//! Find the lists that contain an address, and the sources that put it there.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;
use serde::Serialize;

use crate::config::Config;
use crate::generation::read_cached_body;
use crate::lists::ListName;
use crate::source::{ListType, SourceConfig};
use crate::status::Refreshed;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Lookup {
    pub address: IpAddr,
    /// The written lists that contain the address.
    pub lists: Vec<ListMatch>,
    /// The sources that contain the address.
    pub matches: Vec<SourceMatch>,
    /// Sources that could not be searched, because there is no usable cached copy.
    pub unavailable: Vec<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ListMatch {
    pub name: ListName,
    pub entry: IpNet,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct SourceMatch {
    pub source: String,
    #[serde(rename = "type")]
    pub kind: SourceKind,
    /// The most specific matching entry.
    pub entry: IpNet,
    pub lists: Vec<ListName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Blocklist,
    Allowlist,
    Country,
}

impl From<ListType> for SourceKind {
    fn from(list_type: ListType) -> Self {
        match list_type {
            ListType::Blocklist => Self::Blocklist,
            ListType::Allowlist => Self::Allowlist,
        }
    }
}

/// Search the written lists and the cached sources. Reads whole files, so it blocks.
pub fn lookup(
    config: &Config,
    directory: &Path,
    cache_dir: &Path,
    refreshed: &Refreshed,
    address: IpAddr,
) -> Result<Lookup, String> {
    let mut found = Lookup {
        address,
        lists: Vec::new(),
        matches: Vec::new(),
        unavailable: Vec::new(),
    };
    for name in &config.output.lists {
        let entry = find_in_file(&directory.join(name.file_name()), address)
            .map_err(|error| format!("cannot read list '{name}': {error}"))?;
        if let Some(entry) = entry {
            let name = name.clone();
            found.lists.push(ListMatch { name, entry });
        }
    }

    let every_list = |lists: &Option<Vec<ListName>>| {
        let lists = lists.as_ref().unwrap_or(&config.output.lists);
        lists.clone()
    };
    let cached = |name: &str| {
        let cached = refreshed.sources.get(name)?.cached_source.as_ref()?;
        read_cached_body(cache_dir, cached).ok().flatten()
    };
    for source in config.sources().filter(|source| source.enabled) {
        let (entry, dns_name) = if source.dns_list.is_some() {
            match find_name(source, refreshed, address) {
                Some(name) => (Some(address.into()), Some(name)),
                None => (None, None),
            }
        } else if source.net_list.is_some() {
            (source.find_entry(None, address), None)
        } else {
            let body = cached(&source.name).and_then(|body| String::from_utf8(body).ok());
            if body.is_none() {
                found.unavailable.push(source.name.clone());
            }
            (source.find_entry(body.as_deref(), address), None)
        };
        if let Some(entry) = entry {
            found.matches.push(SourceMatch {
                source: source.name.clone(),
                kind: source.list_type.into(),
                entry,
                lists: every_list(&source.lists),
                dns_name,
                country: None,
            });
        }
    }

    if let Some(geoip) = config.geoip.as_ref().filter(|geoip| geoip.enabled) {
        match cached(&geoip.name).and_then(|body| geoip.find_country(&body, address).ok()) {
            Some(Some((country, entry))) => {
                let lists = geoip.country_lists().remove(&country).flatten();
                found.matches.push(SourceMatch {
                    source: geoip.name.clone(),
                    kind: SourceKind::Country,
                    entry,
                    lists: every_list(&lists),
                    dns_name: None,
                    country: Some(country),
                });
            }
            Some(None) => {}
            None => found.unavailable.push(geoip.name.clone()),
        }
    }
    Ok(found)
}

fn find_name(source: &SourceConfig, refreshed: &Refreshed, address: IpAddr) -> Option<String> {
    let mut names = source.dns_list.iter().flatten();
    names
        .find(|name| {
            let known = refreshed.dns.get(*name);
            known.is_some_and(|addresses| addresses.contains_key(&address))
        })
        .cloned()
}

/// Entries of a written list do not overlap, so the first match is the only one.
fn find_in_file(path: &Path, address: IpAddr) -> std::io::Result<Option<IpNet>> {
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(path)?);
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        // Parsing is most of the work, so leave out the other address family.
        if line.contains(':') == address.is_ipv6()
            && let Ok(entry) = line.trim_end().parse::<IpNet>()
            && entry.contains(&address)
        {
            return Ok(Some(entry));
        }
        line.clear();
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use chrono::Utc;

    use super::*;
    use crate::geoip::{
        CountryRule, CustomGeoIpConfig, CustomGeoIpFormat, GeoIpConfig, GeoIpService,
    };
    use crate::offline::sha256_hex;
    use crate::state::{BlocklistStatus, CachedSource};
    use crate::test_support::{
        inline_source, lists, net, output_config, source_config, test_source,
    };

    struct Fixture {
        directory: tempfile::TempDir,
        config: Config,
        refreshed: Refreshed,
    }

    impl Fixture {
        fn cache(&mut self, name: &str, body: &str) {
            fs::write(self.directory.path().join(name), body).unwrap();
            let cached_source = Some(CachedSource {
                cache_file: name.to_string(),
                sha256: sha256_hex(body.as_bytes()),
                http_validators: None,
            });
            let status = BlocklistStatus {
                cached_source,
                ..BlocklistStatus::default()
            };
            self.refreshed.sources.insert(name.to_string(), status);
        }

        fn lookup(&self, address: &str) -> Lookup {
            let path = self.directory.path();
            let address = address.parse().unwrap();
            lookup(&self.config, path, path, &self.refreshed, address).unwrap()
        }
    }

    /// Lists `a` and `b`. The feed is on both, `own` exempts part of it from `b` only, the names
    /// and the country rule apply to every list.
    fn fixture() -> Fixture {
        let mut feed = test_source("http://feed.invalid/".to_string());
        feed.name = "feed".to_string();
        feed.lists = lists(&["a", "b"]);
        let mut own = inline_source("own", ListType::Allowlist, vec!["192.0.2.0/28"]);
        own.lists = lists(&["b"]);
        let mut names = inline_source("names", ListType::Allowlist, vec![]);
        names.net_list = None;
        names.dns_list = Some(vec!["host.example".to_string()]);
        names.lists = None;
        let mut disabled = inline_source("disabled", ListType::Blocklist, vec!["0.0.0.0/0"]);
        disabled.enabled = false;

        let mut config = source_config(vec![feed, disabled], vec![own, names]);
        config.output = output_config(&["a", "b"]);
        config.geoip = Some(GeoIpConfig {
            name: "geo".to_string(),
            enabled: true,
            refresh_interval: "24h".to_string(),
            service: GeoIpService::Custom,
            api_key_env: None,
            api_key: None,
            custom: Some(CustomGeoIpConfig {
                download_url: "http://geo.invalid/".to_string(),
                format: CustomGeoIpFormat::Csv,
                network_column: "network".to_string(),
                country_code_column: "country_code".to_string(),
                api_key_query_parameter: None,
            }),
            country_rules: vec![CountryRule {
                country_codes: vec!["XA".to_string()],
                lists: None,
            }],
        });

        let directory = tempfile::tempdir().unwrap();
        let header = "# Blockmerge updated at 2026-01-01T00:00:00Z\n";
        let a = format!("{header}192.0.2.0/24\n203.0.113.0/24\n2001:db8::/32\n");
        let b = format!("{header}192.0.2.16/28\n203.0.113.0/24\n2001:db8::/32\n");
        fs::write(directory.path().join("a.txt"), a).unwrap();
        fs::write(directory.path().join("b.txt"), b).unwrap();
        let mut fixture = Fixture {
            directory,
            config,
            refreshed: Refreshed::default(),
        };
        fixture.cache("feed", "bad line\n192.0.2.0/24\n192.0.2.5\n2001:db8::/32\n");
        fixture.cache(
            "geo",
            "network,country_code\n203.0.113.0/24,XA\n198.51.100.0/24,XB\n",
        );
        let known = [("198.51.100.9".parse().unwrap(), Utc::now())].into();
        fixture.refreshed.dns.insert("host.example".into(), known);
        fixture
    }

    fn matched(source: &str, kind: SourceKind, entry: &str, on: &[&str]) -> SourceMatch {
        SourceMatch {
            source: source.to_string(),
            kind,
            entry: net(entry),
            lists: lists(on).unwrap(),
            dns_name: None,
            country: None,
        }
    }

    fn listed(lookup: &Lookup) -> Vec<(&str, String)> {
        let lists = lookup.lists.iter();
        lists
            .map(|list| (list.name.as_str(), list.entry.to_string()))
            .collect()
    }

    #[test]
    fn names_the_lists_and_the_sources_of_an_address() {
        let fixture = fixture();

        let exempt_on_one = fixture.lookup("192.0.2.5");
        assert_eq!(listed(&exempt_on_one), [("a", "192.0.2.0/24".to_string())]);
        assert_eq!(
            exempt_on_one.matches,
            [
                matched("feed", SourceKind::Blocklist, "192.0.2.5/32", &["a", "b"]),
                matched("own", SourceKind::Allowlist, "192.0.2.0/28", &["b"]),
            ]
        );
        assert!(exempt_on_one.unavailable.is_empty());

        let ipv6 = fixture.lookup("2001:db8::1");
        assert_eq!(listed(&ipv6).len(), 2);
        let feed = matched("feed", SourceKind::Blocklist, "2001:db8::/32", &["a", "b"]);
        assert_eq!(ipv6.matches, [feed]);

        let mut country = matched("geo", SourceKind::Country, "203.0.113.0/24", &["a", "b"]);
        country.country = Some("XA".to_string());
        assert_eq!(fixture.lookup("203.0.113.1").matches, [country]);

        let mut name = matched(
            "names",
            SourceKind::Allowlist,
            "198.51.100.9/32",
            &["a", "b"],
        );
        name.dns_name = Some("host.example".to_string());
        let named = fixture.lookup("198.51.100.9");
        assert!(named.lists.is_empty());
        assert_eq!(named.matches, [name]);

        // In the database, but no rule names its country.
        let unlisted = fixture.lookup("198.51.100.1");
        assert!(unlisted.lists.is_empty() && unlisted.matches.is_empty());
    }

    #[test]
    fn reports_sources_without_a_usable_cached_copy() {
        let mut fixture = fixture();
        fs::write(fixture.directory.path().join("feed"), "changed").unwrap();
        fixture.refreshed.sources.remove("geo");
        let found = fixture.lookup("192.0.2.20");
        assert_eq!(found.unavailable, ["feed", "geo"]);
        assert_eq!(listed(&found).len(), 2, "the written lists still count");
    }

    #[test]
    fn fails_when_a_list_cannot_be_read() {
        let fixture = fixture();
        let path = fixture.directory.path();
        fs::remove_file(path.join("b.txt")).unwrap();
        let address = "192.0.2.1".parse().unwrap();
        let error = lookup(&fixture.config, path, path, &fixture.refreshed, address).unwrap_err();
        assert!(error.contains("list 'b'"), "{error}");
    }
}
