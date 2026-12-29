//! Persistent state for completed source updates.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::lists::ListName;

/// Current refresh-state format version.
pub const STATE_VERSION: u32 = 2;

/// Metadata used to validate a cached raw source body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedSource {
    pub cache_file: String,
    pub sha256: String,
    #[serde(default)]
    pub http_validators: Option<HttpValidators>,
}

/// HTTP validators associated with a cached representation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpValidators {
    /// Hash of the effective request URL, including any query parameters.
    pub resource_key: String,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
}

/// Information about the last successful update for a list source.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BlocklistStatus {
    pub last_success_at: Option<String>,
    #[serde(default)]
    pub last_attempt_at: Option<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub cached_source: Option<CachedSource>,
}

/// Information about the last successful output generation.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenerationStatus {
    pub generated_at: String,
    pub lists: BTreeMap<ListName, ListStatus>,
}

/// What the last generation left in a list's file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListStatus {
    pub entries: usize,
    /// When the file's content last changed.
    pub changed_at: String,
}

/// State file tracking last update times for each source.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct StateFile {
    pub version: u32,
    #[serde(default)]
    pub sources: HashMap<String, BlocklistStatus>,
    #[serde(default)]
    pub last_generation: Option<GenerationStatus>,
    #[serde(default)]
    pub dns: crate::dns::DnsState,
}

impl StateFile {
    /// Record a successfully cached source body.
    pub fn mark_success(
        &mut self,
        name: &str,
        last_success_at: String,
        cached_source: CachedSource,
    ) {
        let last_attempt_at = last_success_at.clone();
        self.sources.insert(
            name.to_string(),
            BlocklistStatus {
                last_success_at: Some(last_success_at),
                last_attempt_at: Some(last_attempt_at),
                consecutive_failures: 0,
                cached_source: Some(cached_source),
            },
        );
    }

    /// Increment and return a source's consecutive failure count.
    pub fn mark_failure(&mut self, name: &str, last_attempt_at: String) -> u32 {
        let status = self.sources.entry(name.to_string()).or_default();
        status.last_attempt_at = Some(last_attempt_at);
        status.consecutive_failures = status.consecutive_failures.saturating_add(1);
        status.consecutive_failures
    }

    /// Return current metadata for a source.
    pub fn source(&self, name: &str) -> Option<&BlocklistStatus> {
        self.sources.get(name)
    }

    /// Remove state for a source and return its cache metadata when present.
    pub fn remove_source(&mut self, name: &str) -> Option<CachedSource> {
        self.sources
            .remove(name)
            .and_then(|status| status.cached_source)
    }

    /// Remove cache metadata while retaining failure history.
    pub fn expire_cache(&mut self, name: &str) -> Option<CachedSource> {
        self.sources
            .get_mut(name)
            .and_then(|status| status.cached_source.take())
    }
}

/// Load the state file, returning an empty state when it does not exist.
pub fn load_state(path: impl AsRef<Path>) -> Result<StateFile, Box<dyn std::error::Error>> {
    let path = path.as_ref();
    if path.exists() {
        let mut value: serde_json::Value = serde_json::from_str(&fs::read_to_string(path)?)?;
        if value.get("version").is_none() {
            return Ok(StateFile::default());
        }
        // Version 1 differs only in the last generation, which the next refresh replaces. Its
        // sources are needed to find their cached bodies.
        if value.get("version") == Some(&1.into())
            && let Some(state) = value.as_object_mut()
        {
            state.remove("last_generation");
            state.insert("version".to_string(), STATE_VERSION.into());
        }
        let state: StateFile = serde_json::from_value(value)?;
        if state.version != STATE_VERSION {
            return Err(format!("unsupported refresh state version {}", state.version).into());
        }
        Ok(state)
    } else {
        Ok(StateFile::default())
    }
}

/// Save state as pretty-printed JSON.
pub fn save_state(
    path: impl AsRef<Path>,
    state: &StateFile,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;

    let path = path.as_ref();
    let state = StateFile {
        version: STATE_VERSION,
        sources: state.sources.clone(),
        last_generation: state.last_generation.clone(),
        dns: state.dns.clone(),
    };
    let content = serde_json::to_string_pretty(&state)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    temporary.write_all(content.as_bytes())?;
    // NamedTempFile creates files as 0600; the state holds nothing secret, so
    // keep it readable by other users like a normally written file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_state_file_is_empty() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing.json");

        assert!(load_state(&path).unwrap().sources.is_empty());
    }

    #[test]
    fn ignores_legacy_timestamp_only_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        fs::write(
            &path,
            r#"{"alpha":{"last_updated":"2026-01-01T00:00:00Z"}}"#,
        )
        .unwrap();

        assert!(load_state(&path).unwrap().sources.is_empty());
    }

    #[test]
    fn saves_and_loads_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let mut state = StateFile::default();
        state.sources.insert(
            "alpha".to_string(),
            BlocklistStatus {
                last_success_at: Some("2026-01-01T00:00:00Z".to_string()),
                last_attempt_at: None,
                consecutive_failures: 0,
                cached_source: None,
            },
        );

        save_state(&path, &state).unwrap();

        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&path).unwrap()).unwrap()
                ["version"],
            STATE_VERSION
        );

        assert_eq!(
            load_state(&path)
                .unwrap()
                .sources
                .get("alpha")
                .unwrap()
                .last_success_at
                .as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    #[test]
    fn tracks_successes_and_failures() {
        let mut state = StateFile::default();
        assert_eq!(
            state.mark_failure("failed", "2026-01-01T00:00:00Z".to_string()),
            1
        );
        state.mark_success(
            "successful",
            "2026-01-01T00:00:00Z".to_string(),
            CachedSource {
                cache_file: "successful.body".to_string(),
                sha256: "0".repeat(64),
                http_validators: None,
            },
        );

        assert_eq!(state.sources["failed"].consecutive_failures, 1);
        assert_eq!(state.sources["successful"].consecutive_failures, 0);
    }

    #[test]
    fn loads_version_one_state_without_http_validators() {
        let state: StateFile = serde_json::from_str(
            r#"{
                "version": 1,
                "sources": {
                    "alpha": {
                        "last_success_at": "2026-01-01T00:00:00Z",
                        "cached_source": {
                            "cache_file": "alpha.body",
                            "sha256": "abc"
                        }
                    }
                }
            }"#,
        )
        .unwrap();

        assert_eq!(
            state.sources["alpha"]
                .cached_source
                .as_ref()
                .unwrap()
                .http_validators,
            None
        );
    }

    #[test]
    fn round_trips_http_validators() {
        let cached = CachedSource {
            cache_file: "alpha.body".to_string(),
            sha256: "abc".to_string(),
            http_validators: Some(HttpValidators {
                resource_key: "resource".to_string(),
                etag: Some("\"v1\"".to_string()),
                last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
            }),
        };

        let decoded: CachedSource =
            serde_json::from_str(&serde_json::to_string(&cached).unwrap()).unwrap();

        assert_eq!(decoded, cached);
    }

    #[test]
    fn saves_and_loads_last_generation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let generation = GenerationStatus {
            generated_at: "2026-01-02T00:00:00Z".to_string(),
            lists: [(
                "hostile".to_string().try_into().unwrap(),
                ListStatus {
                    entries: 3,
                    changed_at: "2026-01-01T00:00:00Z".to_string(),
                },
            )]
            .into(),
        };
        let mut state = StateFile {
            last_generation: Some(generation),
            ..StateFile::default()
        };
        state.dns.insert(
            "vpn.example.com".to_string(),
            [("192.0.2.1".parse().unwrap(), chrono::Utc::now())].into(),
        );

        save_state(&path, &state).unwrap();

        assert_eq!(load_state(&path).unwrap().dns, state.dns);
        assert_eq!(
            load_state(&path).unwrap().last_generation,
            state.last_generation
        );
    }

    #[cfg(unix)]
    #[test]
    fn saved_state_is_world_readable() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");

        save_state(&path, &StateFile::default()).unwrap();

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn loads_state_without_last_generation() {
        let state: StateFile = serde_json::from_str(r#"{"version": 1, "sources": {}}"#).unwrap();

        assert_eq!(state.last_generation, None);
    }

    #[test]
    fn version_one_keeps_its_sources_and_dns_addresses() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let text = r#"{
            "version": 1,
            "sources": {"alpha": {
                "last_success_at": "2026-01-01T00:00:00Z",
                "cached_source": {"cache_file": "alpha.body", "sha256": "abc"}
            }},
            "last_generation": {
                "generated_at": "2026-01-01T00:00:00Z",
                "inbound_entries": 3, "outbound_entries": 4
            },
            "dns": {"vpn.example.com": {"192.0.2.1": "2026-01-01T00:00:00Z"}}
        }"#;
        fs::write(&path, text).unwrap();

        let state = load_state(&path).unwrap();
        let cached = state.sources["alpha"].cached_source.as_ref().unwrap();
        assert_eq!(cached.cache_file, "alpha.body");
        assert_eq!(state.dns["vpn.example.com"].len(), 1);
        assert_eq!(state.last_generation, None);

        fs::write(&path, text.replace("\"version\": 1", "\"version\": 3")).unwrap();
        assert!(load_state(&path).is_err());
    }

    #[test]
    fn test_load_state_nonexistent() {
        let temp_dir = std::env::temp_dir();
        let temp_file = temp_dir.join("nonexistent_state.json");
        let state = load_state(temp_file.to_str().unwrap()).unwrap();
        assert!(state.sources.is_empty());
    }

    #[test]
    fn test_save_and_load_state() {
        let temp_dir = std::env::temp_dir();
        let temp_file = temp_dir.join("test_state.json");
        let path = temp_file.to_str().unwrap();

        let mut state = StateFile::default();
        state.sources.insert(
            "source1".to_string(),
            BlocklistStatus {
                last_success_at: Some("2026-01-01T00:00:00Z".to_string()),
                last_attempt_at: None,
                consecutive_failures: 0,
                cached_source: None,
            },
        );

        save_state(path, &state).unwrap();
        let loaded = load_state(path).unwrap();
        assert_eq!(loaded.sources.len(), 1);
        let status = loaded.sources.get("source1").unwrap();
        assert_eq!(
            status.last_success_at.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );

        fs::remove_file(temp_file).unwrap();
    }
}
