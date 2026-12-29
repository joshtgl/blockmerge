//! Configuration model and loading.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use static_web_server::settings::file as sws_file;

use crate::dns::DnsConfig;
use crate::geoip::GeoIpConfig;
use crate::lists::{ListName, describe};
use crate::source::SourceConfig;

/// Top-level configuration containing all list sources.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub blocklists: Vec<SourceConfig>,
    #[serde(default)]
    pub allowlists: Vec<SourceConfig>,
    #[serde(default)]
    pub geoip: Option<GeoIpConfig>,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub web: Option<WebConfig>,
    #[serde(default)]
    pub output: OutputConfig,
    #[serde(default)]
    pub schedule: Option<ScheduleConfig>,
    #[serde(default)]
    pub resilience: ResilienceConfig,
    #[serde(default)]
    pub api: Option<ApiConfig>,
}

/// Where the daemon listens. The API is read-only and has no login.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    /// Addresses that serve only the generated files.
    pub lists: Vec<ApiAddress>,
    /// Addresses that also answer lookups and report on sources and refreshes.
    pub full: Vec<ApiAddress>,
}

/// An address to listen on: `IP:port` or `unix:/path`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub enum ApiAddress {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl TryFrom<String> for ApiAddress {
    type Error = String;

    fn try_from(address: String) -> Result<Self, Self::Error> {
        if let Some(path) = address.strip_prefix("unix:") {
            let path = PathBuf::from(path);
            return if path.is_absolute() {
                Ok(Self::Unix(path))
            } else {
                Err(format!("socket path in {address:?} must be absolute"))
            };
        }
        address.parse().map(Self::Tcp).map_err(|_| {
            format!("invalid address {address:?}: use IP:port, [IPv6]:port or unix:/path")
        })
    }
}

impl fmt::Display for ApiAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(address) => address.fmt(formatter),
            Self::Unix(path) => write!(formatter, "unix:{}", path.display()),
        }
    }
}

impl ApiConfig {
    fn validate(&self) -> Result<(), String> {
        if !cfg!(feature = "api") {
            return Err("this build has no API; remove [api]".to_string());
        }
        if self.lists.is_empty() && self.full.is_empty() {
            return Err("[api] must set lists or full to the addresses to listen on".to_string());
        }
        let mut seen = HashSet::new();
        match self
            .lists
            .iter()
            .chain(&self.full)
            .find(|address| !seen.insert(*address))
        {
            Some(address) => Err(format!("[api] uses address {address} more than once")),
            None => Ok(()),
        }
    }
}

/// Static Web Server settings used by the web binary.
pub type WebConfig = sws_file::Settings;

/// Settings controlling generated blocklist files.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputConfig {
    /// Every list to generate, each written to `<directory>/<name>.txt`.
    #[serde(default)]
    pub lists: Vec<ListName>,
    #[serde(default = "default_output_directory")]
    pub directory: PathBuf,
    /// Prefix generated files with a Blockmerge timestamp comment.
    #[serde(default = "default_timestamp_header")]
    pub timestamp_header: bool,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            lists: Vec::new(),
            directory: default_output_directory(),
            timestamp_header: default_timestamp_header(),
        }
    }
}

fn default_output_directory() -> PathBuf {
    PathBuf::from("output")
}

fn default_timestamp_header() -> bool {
    true
}

/// Refresh schedule configuration.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ScheduleConfig {
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub cron: Option<String>,
    #[serde(default = "default_run_on_startup")]
    pub run_on_startup: bool,
}

fn default_run_on_startup() -> bool {
    true
}

/// Policy controlling cached fallback after source retrieval failures.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ResilienceConfig {
    #[serde(default = "default_resilience_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_stale_age")]
    pub max_stale_age: String,
    #[serde(default = "default_max_consecutive_failures")]
    pub max_consecutive_failures: u32,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            enabled: default_resilience_enabled(),
            max_stale_age: default_max_stale_age(),
            max_consecutive_failures: default_max_consecutive_failures(),
        }
    }
}

/// Parsed resilience settings used at refresh time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResiliencePolicy {
    pub enabled: bool,
    pub max_stale_age: Duration,
    pub max_consecutive_failures: u32,
}

fn default_resilience_enabled() -> bool {
    true
}

fn default_max_stale_age() -> String {
    "24h".to_string()
}

fn default_max_consecutive_failures() -> u32 {
    4
}

impl ResilienceConfig {
    /// Validate and parse the configured resilience settings.
    pub fn policy(&self) -> Result<ResiliencePolicy, Box<dyn std::error::Error>> {
        let max_stale_age = crate::schedule::parse_interval_duration(&self.max_stale_age)?;
        if max_stale_age.is_zero() {
            return Err("resilience max_stale_age must be greater than zero".into());
        }
        if self.max_consecutive_failures == 0 {
            return Err("resilience max_consecutive_failures must be greater than zero".into());
        }
        Ok(ResiliencePolicy {
            enabled: self.enabled,
            max_stale_age,
            max_consecutive_failures: self.max_consecutive_failures,
        })
    }
}

impl Config {
    /// Iterate over blocklist and allowlist sources.
    pub fn sources(&self) -> impl Iterator<Item = &SourceConfig> {
        self.blocklists.iter().chain(self.allowlists.iter())
    }

    /// Return the configured source with `name`.
    pub fn source_by_name(&self, name: &str) -> Option<&SourceConfig> {
        self.sources().find(|source| source.name == name)
    }

    /// Return the configured GeoIP source with `name`.
    pub fn geoip_by_name(&self, name: &str) -> Option<&GeoIpConfig> {
        self.geoip.as_ref().filter(|geoip| geoip.name == name)
    }

    /// Return the total configured source count.
    pub fn source_count(&self) -> usize {
        self.blocklists.len() + self.allowlists.len() + usize::from(self.geoip_enabled())
    }

    pub fn geoip_enabled(&self) -> bool {
        self.geoip.as_ref().is_some_and(|geoip| geoip.enabled)
    }

    /// Whether any enabled source looks up DNS names.
    pub fn uses_dns(&self) -> bool {
        self.sources()
            .any(|source| source.enabled && source.dns_list.is_some())
    }

    /// Log where country rules apply, because those without `lists` also cover lists added later.
    pub fn log_country_rules(&self) {
        for rule in self.geoip.iter().flat_map(|geoip| &geoip.country_rules) {
            println!(
                "Country rule {}: {}",
                rule.country_codes.join(", "),
                describe(rule.lists.as_deref())
            );
        }
    }

    fn validate_lists(&self) -> Result<(), String> {
        let declared = &self.output.lists;
        if declared.is_empty() {
            return Err(format!(
                "[output] lists must name at least one list to generate; {UPGRADING}"
            ));
        }
        reject_repeated("[output]", declared)?;
        let mut unused: HashSet<_> = declared.iter().collect();

        for source in &self.blocklists {
            if source.lists.is_none() {
                return Err(format!(
                    "blocklist '{}' must set lists to the lists it belongs on",
                    source.name
                ));
            }
        }
        let sources = self
            .sources()
            .map(|source| (format!("source '{}'", source.name), &source.lists));
        let rules = self
            .geoip
            .iter()
            .flat_map(|geoip| &geoip.country_rules)
            .map(|rule| {
                let countries = rule.country_codes.join(", ");
                (format!("geoip country rule for {countries}"), &rule.lists)
            });
        for (user, lists) in sources.chain(rules) {
            let Some(lists) = lists else { continue };
            if lists.is_empty() {
                return Err(format!("{user} has an empty lists setting"));
            }
            reject_repeated(&user, lists)?;
            if let Some(unknown) = lists.iter().find(|name| !declared.contains(name)) {
                return Err(format!(
                    "{user} uses list '{unknown}', which [output] lists does not declare"
                ));
            }
        }

        // An allowlist alone cannot put anything on a list.
        let blocking = self.blocklists.iter().map(|source| &source.lists).chain(
            self.geoip
                .iter()
                .flat_map(|geoip| geoip.country_rules.iter().map(|rule| &rule.lists)),
        );
        for lists in blocking {
            match lists {
                Some(lists) => unused.retain(|name| !lists.contains(name)),
                None => unused.clear(),
            }
        }
        match unused.into_iter().min() {
            Some(name) => Err(format!(
                "no blocklist or country rule uses list '{name}' from [output] lists"
            )),
            None => Ok(()),
        }
    }

    /// Return refresh scheduling settings when present.
    pub fn schedule_config(&self) -> Result<&ScheduleConfig, Box<dyn std::error::Error>> {
        self.schedule
            .as_ref()
            .ok_or_else(|| "missing required [schedule] config section".into())
    }

    /// Return validated source-fallback policy.
    pub fn resilience_policy(&self) -> Result<ResiliencePolicy, Box<dyn std::error::Error>> {
        self.resilience.policy()
    }
}

const UPGRADING: &str =
    "configurations from before named lists need changes, see \"Upgrading\" in the README";

fn reject_repeated(user: &str, lists: &[ListName]) -> Result<(), String> {
    let mut seen = HashSet::new();
    match lists.iter().find(|name| !seen.insert(*name)) {
        Some(name) => Err(format!("{user} names list '{name}' more than once")),
        None => Ok(()),
    }
}

/// Load configuration from a TOML file.
pub fn load_config(path: &str) -> Result<Config, Box<dyn std::error::Error>> {
    let content = fs::read_to_string(path)?;
    let mut config: Config = toml::from_str(&content).map_err(|error| {
        let mut message = error.to_string();
        if error.message().contains("unknown field `direction`") {
            message = format!("{}\n{UPGRADING}", message.trim_end());
        }
        message
    })?;

    for source in &mut config.blocklists {
        source.list_type = crate::source::ListType::Blocklist;
    }
    for source in &mut config.allowlists {
        source.list_type = crate::source::ListType::Allowlist;
    }

    let mut names = HashSet::new();
    for source in config.sources() {
        if !names.insert(source.name.clone()) {
            return Err(format!("duplicate source name '{}'", source.name).into());
        }
        source.validate_dns_list()?;
    }
    config.dns.validate()?;
    if let Some(geoip) = config.geoip.as_ref() {
        geoip.validate()?;
        if !names.insert(geoip.name.clone()) {
            return Err(format!("duplicate source name '{}'", geoip.name).into());
        }
    }
    config.validate_lists()?;
    if let Some(api) = &config.api {
        api.validate()?;
    }

    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::source::ListType;
    use crate::test_support::lists;

    #[test]
    fn loads_sources_with_their_containing_list_type() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("blockmerge.toml");
        fs::write(
            &path,
            r#"
[output]
lists = ["inbound"]

[[blocklists]]
name = "blocked"
lists = ["inbound"]
net_list = ["192.0.2.0/24"]

[[allowlists]]
name = "allowed"
net_list = ["198.51.100.0/24"]
"#,
        )
        .unwrap();

        let config = load_config(path.to_str().unwrap()).unwrap();

        assert_eq!(config.blocklists[0].list_type, ListType::Blocklist);
        assert_eq!(config.allowlists[0].list_type, ListType::Allowlist);
        assert_eq!(
            config.source_by_name("blocked").unwrap().lists,
            lists(&["inbound"])
        );
    }

    #[test]
    fn rejects_duplicate_source_names() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("blockmerge.toml");
        fs::write(
            &path,
            r#"
[[blocklists]]
name = "duplicate"
net_list = ["192.0.2.0/24"]

[[allowlists]]
name = "duplicate"
net_list = ["198.51.100.0/24"]
"#,
        )
        .unwrap();

        assert!(
            load_config(path.to_str().unwrap())
                .unwrap_err()
                .to_string()
                .contains("duplicate source name")
        );
    }

    #[test]
    fn loads_geoip_rules_and_rejects_a_short_refresh_interval() {
        let config: Config = toml::from_str(
            r#"
[geoip]
service = "custom"
refresh_interval = "24h"

[geoip.custom]
download_url = "https://example.com/ip-to-country.csv"
format = "csv"

[[geoip.country_rules]]
country_codes = ["US"]
lists = ["inbound", "outbound"]
"#,
        )
        .unwrap();
        assert_eq!(config.geoip.as_ref().unwrap().name, "geoip");
        config.geoip.as_ref().unwrap().validate().unwrap();

        let invalid: Config = toml::from_str(
            r#"
[geoip]
service = "custom"
refresh_interval = "1h"

[geoip.custom]
download_url = "https://example.com/ip-to-country.csv"
format = "csv"

[[geoip.country_rules]]
country_codes = ["US"]
"#,
        )
        .unwrap();
        assert!(invalid.geoip.as_ref().unwrap().validate().is_err());
    }

    #[test]
    fn requires_a_geoip_download_url() {
        let error = toml::from_str::<Config>(
            r#"
[geoip]
service = "custom"

[geoip.custom]
format = "csv"

[[geoip.country_rules]]
country_codes = ["US"]
"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("download_url"));
    }

    #[test]
    fn defaults_resilience_and_validates_overrides() {
        let config: Config = toml::from_str("").unwrap();
        assert!(config.resilience.enabled);
        assert!(config.output.timestamp_header);
        assert_eq!(
            config.resilience_policy().unwrap().max_consecutive_failures,
            4
        );

        let invalid: Config = toml::from_str(
            r#"
[resilience]
max_stale_age = "0s"
max_consecutive_failures = 0
"#,
        )
        .unwrap();
        assert!(invalid.resilience_policy().is_err());
    }

    #[test]
    fn allows_timestamp_headers_to_be_disabled() {
        let config: Config = toml::from_str(
            r#"
[output]
timestamp_header = false
"#,
        )
        .unwrap();

        assert!(!config.output.timestamp_header);
    }

    #[test]
    fn test_load_config_valid() {
        let toml_content = r#"
            [output]
            lists = ["inbound"]

            [[blocklists]]
            name = "source1"
            lists = ["inbound"]
            url = "http://example.com/list1.txt"
            enabled = true

            [[allowlists]]
            name = "source2"
            url = "http://example.com/list2.txt"
            comment_char = "!"
            field_separator = "\t"
            extract_field = 2
            net_json = "prefixes/ipv4Prefix"
            net_list = ["10.0.0.0/8", "::1/128"]
            rate_limited = true
            enabled = false
        "#;
        let temp_dir = std::env::temp_dir();
        let temp_file = temp_dir.join("test_config.toml");
        fs::write(&temp_file, toml_content).unwrap();

        let config = load_config(temp_file.to_str().unwrap()).unwrap();
        assert_eq!(config.source_count(), 2);

        let source1 = config.source_by_name("source1").unwrap();
        assert_eq!(source1.name, "source1");
        assert_eq!(source1.url.as_deref(), Some("http://example.com/list1.txt"));
        assert!(source1.enabled);
        assert_eq!(source1.lists, lists(&["inbound"]));
        assert_eq!(source1.list_type, ListType::Blocklist);

        let source2 = config.source_by_name("source2").unwrap();
        assert_eq!(source2.name, "source2");
        assert_eq!(source2.url.as_deref(), Some("http://example.com/list2.txt"));
        assert_eq!(source2.list_type, ListType::Allowlist);
        assert_eq!(source2.comment_char, "!");
        assert_eq!(source2.field_separator, Some("\t".to_string()));
        assert_eq!(source2.extract_field, Some(2));
        assert_eq!(source2.net_json.as_deref(), Some("prefixes/ipv4Prefix"));
        assert_eq!(
            source2.net_list.as_deref(),
            Some(&["10.0.0.0/8".to_string(), "::1/128".to_string()][..])
        );
        assert!(source2.rate_limited);
        assert!(!source2.enabled);
        assert_eq!(source2.lists, None);

        fs::remove_file(temp_file).unwrap();
    }

    #[test]
    fn test_load_config_missing_file() {
        let result = load_config("/tmp/nonexistent_config_12345.toml");
        assert!(result.is_err());
    }

    #[test]
    fn validates_dns_lists() {
        let load = |text: &str| {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("blockmerge.toml");
            fs::write(&path, text).unwrap();
            load_config(path.to_str().unwrap()).map_err(|error| error.to_string())
        };
        let base = "[output]\nlists = [\"a\"]\n[[blocklists]]\nname = \"x\"\nlists = [\"a\"]\nnet_list = []\n";
        let load = |text: &str| load(&format!("{base}{text}"));
        let names = "name = \"names\"\ndns_list = [\"vpn.example.com\"]\n";

        let config = load(&format!("[[allowlists]]\n{names}")).unwrap();
        assert!(config.uses_dns());
        assert_eq!(config.dns, DnsConfig::default());

        for (text, message) in [
            (format!("[[blocklists]]\n{names}"), "only for allowlists"),
            (
                format!("[[allowlists]]\n{names}net_list = []"),
                "cannot be combined",
            ),
            (
                "[[allowlists]]\nname = \"names\"\ndns_list = [\"*.example.com\"]".to_string(),
                "not a DNS name",
            ),
            ("[dns]\ninterval = \"0s\"".to_string(), "at least 1s"),
            (
                "[dns]\ngrace_period = \"soon\"".to_string(),
                "invalid interval",
            ),
        ] {
            let error = load(&text).unwrap_err();
            assert!(error.contains(message), "{error}");
        }
    }

    #[test]
    fn validates_api_addresses() {
        let load = |text: &str| {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("blockmerge.toml");
            let feed = "[output]\nlists = [\"a\"]\n[[blocklists]]\nname = \"feed\"\nnet_list = []\nlists = [\"a\"]\n";
            fs::write(&path, format!("{feed}{text}")).unwrap();
            load_config(path.to_str().unwrap()).map_err(|error| error.to_string())
        };
        assert_eq!(load("").unwrap().api, None);
        let valid = "[api]\nlists = [\"0.0.0.0:80\", \"[::]:80\"]\nfull = [\"unix:/run/a.sock\"]";
        if !cfg!(feature = "api") {
            let error = load(valid).unwrap_err();
            assert!(error.contains("this build has no API"), "{error}");
            return;
        }
        let api = load(valid).unwrap().api.unwrap();
        let shown: Vec<_> = api.lists.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["0.0.0.0:80", "[::]:80"]);
        assert_eq!(api.full, [ApiAddress::Unix("/run/a.sock".into())]);

        for (text, message) in [
            ("[api]", "must set lists or full"),
            ("[api]\nlists = [\"localhost:80\"]", "invalid address"),
            ("[api]\nlists = [\"127.0.0.1\"]", "invalid address"),
            ("[api]\nfull = [\"unix:a.sock\"]", "must be absolute"),
            (
                "[api]\nlists = [\"127.0.0.1:80\"]\nfull = [\"127.0.0.1:80\"]",
                "more than once",
            ),
            ("[api]\nlisten = []", "unknown field `listen`"),
            ("[ap]\nlists = []", "unknown field `ap`"),
        ] {
            let error = load(text).unwrap_err();
            assert!(error.contains(message), "{text}: {error}");
        }
    }

    #[test]
    fn validates_lists() {
        let load = |text: &str| {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("blockmerge.toml");
            fs::write(&path, text).unwrap();
            load_config(path.to_str().unwrap()).map_err(|error| error.to_string())
        };
        let output = |names: &str| format!("[output]\nlists = [{names}]\n");
        let source = |kind: &str, extra: &str| {
            format!("[[{kind}]]\nname = \"my-{kind}\"\nnet_list = []\n{extra}\n")
        };
        let geoip = |rule: &str| {
            format!(
                "[geoip]\nenabled = false\nservice = \"custom\"\n[geoip.custom]\ndownload_url = \"https://example.com/a.csv\"\nformat = \"csv\"\n[[geoip.country_rules]]\ncountry_codes = [\"XX\"]\n{rule}\n"
            )
        };
        let a = r#"lists = ["a"]"#;
        let ab = r#"lists = ["a", "b"]"#;

        for valid in [
            output(r#""a""#) + &source("blocklists", a) + &source("allowlists", ""),
            output(r#""a", "b""#) + &source("blocklists", ab) + &source("allowlists", a),
            // A country rule without lists is on both, and disabled sources count as users.
            output(r#""a", "b""#) + &geoip(""),
            output(r#""a", "b""#) + &source("blocklists", a) + &geoip(r#"lists = ["b"]"#),
            output(r#""a""#) + &source("blocklists", &format!("{a}\nenabled = false")),
        ] {
            load(&valid).unwrap_or_else(|error| panic!("{error}\n{valid}"));
        }

        let old = "Upgrading";
        for (text, message) in [
            (source("blocklists", a), old),
            (source("blocklists", ""), old),
            (source("blocklists", "direction = \"both\""), old),
            (source("allowlists", "direction = \"both\""), old),
            (geoip("direction = \"both\""), old),
            (
                output(r#""a""#) + &source("blocklists", ""),
                "blocklist 'my-blocklists' must set lists",
            ),
            (output(r#""a", "a""#), "more than once"),
            (output(r#""../a""#), "invalid list name"),
            (
                output(r#""a""#) + &source("blocklists", "lists = []"),
                "empty lists",
            ),
            (
                output(r#""a""#) + &source("blocklists", r#"lists = ["a", "a"]"#),
                "source 'my-blocklists' names list 'a' more than once",
            ),
            (
                output(r#""a""#) + &source("blocklists", a) + &source("allowlists", ab),
                "source 'my-allowlists' uses list 'b'",
            ),
            (
                output(r#""a""#) + &geoip(ab),
                "geoip country rule for XX uses list 'b'",
            ),
            (
                output(r#""a", "b""#) + &source("blocklists", a) + &source("allowlists", ""),
                "no blocklist or country rule uses list 'b'",
            ),
            // Ignoring a misspelled setting would apply these to every list.
            (
                output(r#""a""#)
                    + &source("blocklists", a)
                    + &source("allowlists", r#"list = ["a"]"#),
                "unknown field `list`",
            ),
            (
                output(r#""a""#) + &geoip(r#"list = ["a"]"#),
                "unknown field `list`",
            ),
            (
                output(r#""a""#) + "dir = \"/tmp\"\n" + &source("blocklists", a),
                "unknown field `dir`",
            ),
        ] {
            let error = load(&text).expect_err(&text);
            assert!(error.contains(message), "{error}\n{text}");
        }
    }
}
