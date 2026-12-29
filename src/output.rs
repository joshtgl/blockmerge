//! Rendering and safely writing generated blocklist files.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use reqwest::Client;
use serde::Serialize;

use crate::config::Config;
use crate::generation::{
    RefreshContext, RetrievedBlocklists, retrieve_blocklists_after_dns_change,
    retrieve_blocklists_with_resilience,
};
use crate::lists::{ListAccumulators, ListName};
use crate::ranges::IpRanges;
use crate::state::{GenerationStatus, ListStatus, save_state};

const TIMESTAMP_HEADER_PREFIX: &str = "# Blockmerge updated at ";
const COMPARISON_BUFFER_SIZE: usize = 64 * 1024;

/// Describes the generated lists for programs that fetch them.
pub(crate) const INDEX_FILE: &str = "lists.json";
const INDEX_VERSION: u32 = 1;

/// A list's file after a refresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenList {
    pub name: ListName,
    pub path: PathBuf,
    pub entries: usize,
    /// Whether this refresh replaced the file.
    pub updated: bool,
    /// When the content last changed. Unchanged files are left alone, so this is the file's time.
    pub changed_at: String,
}

#[derive(Serialize)]
struct Index<'a> {
    version: u32,
    generated_at: &'a str,
    lists: Vec<IndexEntry<'a>>,
}

#[derive(Serialize)]
struct IndexEntry<'a> {
    name: &'a ListName,
    file: String,
    entries: usize,
    changed_at: &'a str,
}

/// Format networks as one CIDR per line and return the entry count.
pub fn format_blocklist_output(blocklist: &IpRanges) -> (String, usize) {
    let mut output = String::new();
    let mut final_entries = 0;
    for network in blocklist.ipv4_networks() {
        output.push_str(&network.to_string());
        output.push('\n');
        final_entries += 1;
    }
    for network in blocklist.ipv6_networks() {
        output.push_str(&network.to_string());
        output.push('\n');
        final_entries += 1;
    }
    (output, final_entries)
}

/// What caused a refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshTrigger {
    /// The configured schedule: retrieve every source.
    Schedule,
    /// The DNS interval: look up names, and rebuild only if their addresses changed.
    Dns,
}

async fn retrieve(
    client: &Client,
    config: &Config,
    context: &mut RefreshContext,
    trigger: RefreshTrigger,
) -> Result<Option<RetrievedBlocklists>, Box<dyn std::error::Error>> {
    match trigger {
        RefreshTrigger::Schedule => retrieve_blocklists_with_resilience(client, config, context)
            .await
            .map(Some),
        RefreshTrigger::Dns => retrieve_blocklists_after_dns_change(client, config, context).await,
    }
}

/// Retrieve the sources as `trigger` requires, write every list into `directory`, and save the
/// refresh state. Returns `None` when the existing files are still right.
pub async fn refresh(
    client: &Client,
    config: &Config,
    directory: &Path,
    context: &mut RefreshContext,
    state_file: &Path,
    trigger: RefreshTrigger,
) -> Result<Option<Vec<WrittenList>>, Box<dyn std::error::Error>> {
    let retrieved = retrieve(client, config, context, trigger).await?;
    // Keep the state in step with the source cache even if the lists cannot be written.
    save_state(state_file, &context.state)?;
    let Some(retrieved) = retrieved else {
        return Ok(None);
    };
    let written = write_lists(retrieved.lists, directory, config.output.timestamp_header)?;
    context.dns_pending = false;

    for list in &written {
        println!(
            "List '{}': {} entries ({}) in {}",
            list.name,
            list.entries,
            if list.updated { "updated" } else { "unchanged" },
            list.path.display()
        );
    }
    let previous = context.state.last_generation.take().unwrap_or_default();
    for name in previous.lists.keys() {
        if !config.output.lists.contains(name) {
            println!(
                "List '{name}' is no longer generated; if nothing reads it, delete {}",
                directory.join(name.file_name()).display()
            );
        }
    }

    let generated_at = Utc::now().to_rfc3339();
    write_index(directory, &generated_at, &written)?;
    context.state.last_generation = Some(GenerationStatus {
        generated_at,
        lists: written
            .iter()
            .map(|list| {
                let status = ListStatus {
                    entries: list.entries,
                    changed_at: list.changed_at.clone(),
                };
                (list.name.clone(), status)
            })
            .collect(),
    });
    save_state(state_file, &context.state)?;
    Ok(Some(written))
}

/// Write each list whose content or header setting differs from its file.
///
/// A timestamp header is deliberately ignored during comparison, so an unchanged list keeps its
/// timestamp and modification time. Lists are rendered one at a time to bound memory use.
pub fn write_lists(
    lists: ListAccumulators,
    directory: &Path,
    timestamp_header: bool,
) -> Result<Vec<WrittenList>, Box<dyn std::error::Error>> {
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut written = Vec::new();
    for (name, ranges) in lists.into_ranges() {
        let path = directory.join(name.file_name());
        let (payload, entries) = format_blocklist_output(&ranges);
        drop(ranges);
        let updated = write_output_if_changed(&path, &payload, timestamp_header, &timestamp)
            .map_err(|error| format!("write list '{name}' to {}: {error}", path.display()))?;
        let changed_at = DateTime::<Utc>::from(fs::metadata(&path)?.modified()?).to_rfc3339();
        written.push(WrittenList {
            name,
            path,
            entries,
            updated,
            changed_at,
        });
    }
    Ok(written)
}

fn write_index(
    directory: &Path,
    generated_at: &str,
    written: &[WrittenList],
) -> Result<(), Box<dyn std::error::Error>> {
    let index = Index {
        version: INDEX_VERSION,
        generated_at,
        lists: written
            .iter()
            .map(|list| IndexEntry {
                name: &list.name,
                file: list.name.file_name(),
                entries: list.entries,
                changed_at: &list.changed_at,
            })
            .collect(),
    };
    let content = serde_json::to_string_pretty(&index)? + "\n";
    write_new_output(&directory.join(INDEX_FILE), &content, false, "").map(|_| ())
}

fn write_output_if_changed(
    path: &Path,
    payload: &str,
    timestamp_header: bool,
    timestamp: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    match existing_output_matches(path, payload, timestamp_header) {
        Ok(true) => return Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return write_new_output(path, payload, timestamp_header, timestamp);
        }
        Err(error) => return Err(error.into()),
        Ok(false) => {}
    }

    write_new_output(path, payload, timestamp_header, timestamp)
}

/// Compare an existing output file with a generated payload without loading the
/// existing file into memory.
fn existing_output_matches(
    path: &Path,
    payload: &str,
    timestamp_header: bool,
) -> std::io::Result<bool> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(COMPARISON_BUFFER_SIZE, file);
    let mut prefix = [0; TIMESTAMP_HEADER_PREFIX.len()];
    let prefix_length = read_prefix(&mut reader, &mut prefix)?;
    let header_state = if prefix_length == prefix.len()
        && prefix.as_slice() == TIMESTAMP_HEADER_PREFIX.as_bytes()
    {
        if consume_timestamp_header(&mut reader)? {
            TimestampHeaderState::Present
        } else {
            TimestampHeaderState::Malformed
        }
    } else {
        TimestampHeaderState::Absent
    };
    if header_state == TimestampHeaderState::Malformed {
        return Ok(false);
    }
    let has_timestamp_header = header_state == TimestampHeaderState::Present;

    if has_timestamp_header != timestamp_header {
        return Ok(false);
    }

    let mut payload_offset = 0;
    if !has_timestamp_header {
        let Some(chunk) = prefix.get(..prefix_length) else {
            return Ok(false);
        };
        if !compare_chunk(chunk, payload.as_bytes(), &mut payload_offset) {
            return Ok(false);
        }
    }

    let mut buffer = [0; COMPARISON_BUFFER_SIZE];
    loop {
        let read = reader.read(&mut buffer)?;
        let Some(chunk) = buffer.get(..read) else {
            return Ok(false);
        };
        if chunk.is_empty() {
            return Ok(payload_offset == payload.len());
        }
        if !compare_chunk(chunk, payload.as_bytes(), &mut payload_offset) {
            return Ok(false);
        }
    }
}

fn read_prefix(reader: &mut BufReader<File>, prefix: &mut [u8]) -> std::io::Result<usize> {
    let mut prefix_length = 0;
    while let Some(remaining) = prefix.get_mut(prefix_length..) {
        if remaining.is_empty() {
            break;
        }
        let read = reader.read(remaining)?;
        if read == 0 {
            break;
        }
        prefix_length += read;
    }
    Ok(prefix_length)
}

/// Consume the remainder of a recognized timestamp line without allocating for
/// the line. Returns false for an unterminated header.
fn consume_timestamp_header(reader: &mut BufReader<File>) -> std::io::Result<bool> {
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(false);
        }
        if let Some(newline) = buffer.iter().position(|byte| *byte == b'\n') {
            reader.consume(newline + 1);
            return Ok(true);
        }
        let consumed = buffer.len();
        reader.consume(consumed);
    }
}

fn compare_chunk(chunk: &[u8], payload: &[u8], payload_offset: &mut usize) -> bool {
    let Some(end) = payload_offset.checked_add(chunk.len()) else {
        return false;
    };
    let Some(payload_chunk) = payload.get(*payload_offset..end) else {
        return false;
    };
    if chunk != payload_chunk {
        return false;
    }
    *payload_offset += chunk.len();
    true
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimestampHeaderState {
    Absent,
    Present,
    Malformed,
}

fn write_new_output(
    path: &Path,
    payload: &str,
    timestamp_header: bool,
    timestamp: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let temporary_path = temp_output_path(path);
    if let Err(error) = write_output_temp(&temporary_path, payload, timestamp_header, timestamp) {
        cleanup_temp_file(&temporary_path);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temporary_path, path) {
        cleanup_temp_file(&temporary_path);
        return Err(error.into());
    }
    Ok(true)
}

fn write_output_temp(
    path: &Path,
    payload: &str,
    timestamp_header: bool,
    timestamp: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut writer = BufWriter::new(File::create(path)?);
    if timestamp_header {
        writer.write_all(TIMESTAMP_HEADER_PREFIX.as_bytes())?;
        writer.write_all(timestamp.as_bytes())?;
        writer.write_all(b"\n")?;
    }
    writer.write_all(payload.as_bytes())?;
    writer.flush()?;
    Ok(())
}

fn temp_output_path(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("blockmerge-output")
    ))
}

fn cleanup_temp_file(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::ListType;
    use crate::test_support::{inline_source, lists, net, output_config, source_config};

    /// Write one list with these networks and report whether its file was replaced.
    fn write_one(directory: &Path, networks: &[&str], timestamp_header: bool) -> bool {
        let names = lists(&["hostile"]).unwrap();
        let mut accumulators = ListAccumulators::new(&names);
        let mut targets = accumulators.select(ListType::Blocklist, None);
        for network in networks {
            targets.add(net(network));
        }
        let written = write_lists(accumulators, directory, timestamp_header).unwrap();
        assert_eq!(written[0].entries, networks.len());
        written[0].updated
    }

    #[test]
    fn unchanged_lists_keep_their_file_and_header() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("hostile.txt");
        assert!(write_one(
            directory.path(),
            &["192.0.2.0/24", "2001:db8::/32"],
            true
        ));
        let original = fs::read_to_string(&path).unwrap();
        let (header, payload) = original.split_once('\n').unwrap();
        let timestamp = header.strip_prefix(TIMESTAMP_HEADER_PREFIX).unwrap();
        assert!(DateTime::parse_from_rfc3339(timestamp).is_ok());
        assert_eq!(payload, "192.0.2.0/24\n2001:db8::/32\n");

        // An old modification time shows whether the file is replaced, and is reported.
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(!write_one(
            directory.path(),
            &["192.0.2.0/24", "2001:db8::/32"],
            true
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), old);

        assert!(write_one(directory.path(), &["192.0.2.0/24"], true));
        assert_ne!(fs::metadata(&path).unwrap().modified().unwrap(), old);
    }

    #[test]
    fn compares_payloads_across_multiple_streaming_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("list.txt");
        let payload = format!("{}\n", "1".repeat(COMPARISON_BUFFER_SIZE * 2));
        let write = |payload: &str| write_output_if_changed(&path, payload, true, "now").unwrap();
        assert!(write(&payload));
        assert!(!write(&payload));
        let mut changed = payload;
        changed.replace_range(COMPARISON_BUFFER_SIZE..COMPARISON_BUFFER_SIZE + 1, "2");
        assert!(write(&changed));
    }

    #[test]
    fn rewrites_an_unterminated_timestamp_header() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("hostile.txt");
        fs::write(&path, format!("{TIMESTAMP_HEADER_PREFIX}unterminated")).unwrap();
        assert!(write_one(directory.path(), &["192.0.2.0/24"], true));
        assert!(
            fs::read_to_string(path)
                .unwrap()
                .ends_with("\n192.0.2.0/24\n")
        );
    }

    #[test]
    fn disabling_timestamp_headers_rewrites_existing_outputs_without_them() {
        let directory = tempfile::tempdir().unwrap();
        assert!(write_one(directory.path(), &["192.0.2.0/24"], true));
        assert!(write_one(directory.path(), &["192.0.2.0/24"], false));
        assert_eq!(
            fs::read_to_string(directory.path().join("hostile.txt")).unwrap(),
            "192.0.2.0/24\n"
        );
        assert!(!write_one(directory.path(), &["192.0.2.0/24"], false));
    }

    #[test]
    fn a_failed_write_names_the_list_and_leaves_no_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        // A directory in the file's place cannot be replaced.
        fs::create_dir(directory.path().join("hostile.txt")).unwrap();
        let names = lists(&["hostile"]).unwrap();
        let error = write_lists(ListAccumulators::new(&names), directory.path(), true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("write list 'hostile'"), "{error}");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn refresh_writes_every_list_its_index_and_the_state() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        let state_file = directory.path().join("state.json");
        let names = ["scanners", "hostile", "empty"];
        let mut scanners = inline_source("scan", ListType::Blocklist, vec!["192.0.2.0/24"]);
        scanners.lists = lists(&["scanners"]);
        let mut hostile = inline_source(
            "both",
            ListType::Blocklist,
            vec!["198.51.100.0/24", "2001:db8::/32"],
        );
        hostile.lists = lists(&["scanners", "hostile"]);
        let mut empty = inline_source("off", ListType::Blocklist, vec!["203.0.113.0/24"]);
        empty.lists = lists(&["empty"]);
        empty.enabled = false;
        let mut config = source_config(vec![scanners, hostile, empty], Vec::new());
        config.output = output_config(&names);
        let mut context = RefreshContext::new(
            config.resilience_policy().unwrap(),
            Default::default(),
            directory.path().join("cache"),
        );
        let client = Client::new();
        let read = |name: &str| fs::read_to_string(output.join(name)).unwrap();
        let index = || serde_json::from_str::<serde_json::Value>(&read("lists.json")).unwrap();

        let written = refresh(
            &client,
            &config,
            &output,
            &mut context,
            &state_file,
            RefreshTrigger::Schedule,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(written.iter().all(|list| list.updated));
        assert!(
            read("scanners.txt").ends_with("Z\n192.0.2.0/24\n198.51.100.0/24\n2001:db8::/32\n")
        );
        assert!(read("hostile.txt").ends_with("Z\n198.51.100.0/24\n2001:db8::/32\n"));
        assert_eq!(read("empty.txt").lines().count(), 1);

        let first = index();
        assert_eq!(first["version"], 1);
        let entries: Vec<_> = first["lists"]
            .as_array()
            .unwrap()
            .iter()
            .map(|list| {
                let changed_at = list["changed_at"].as_str().unwrap();
                assert!(DateTime::parse_from_rfc3339(changed_at).is_ok());
                (
                    list["name"].as_str().unwrap(),
                    list["file"].as_str().unwrap(),
                    list["entries"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            entries,
            [
                ("scanners", "scanners.txt", 3),
                ("hostile", "hostile.txt", 2),
                ("empty", "empty.txt", 0)
            ]
        );
        let state = crate::state::load_state(&state_file).unwrap();
        let generation = state.last_generation.unwrap();
        assert_eq!(generation.generated_at, first["generated_at"]);
        assert_eq!(generation.lists.len(), 3);

        // The next refresh changes nothing and no longer generates one of the lists.
        config.output.lists.pop();
        let written = refresh(
            &client,
            &config,
            &output,
            &mut context,
            &state_file,
            RefreshTrigger::Schedule,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(written.iter().all(|list| !list.updated));
        let second = index();
        assert_ne!(second["generated_at"], first["generated_at"]);
        assert_eq!(second["lists"][0], first["lists"][0]);
        assert_eq!(second["lists"].as_array().unwrap().len(), 2);
        assert!(output.join("empty.txt").exists(), "files are not deleted");

        // Without DNS names that changed there is nothing to rebuild.
        let trigger = RefreshTrigger::Dns;
        let rebuilt = refresh(
            &client,
            &config,
            &output,
            &mut context,
            &state_file,
            trigger,
        )
        .await
        .unwrap();
        assert_eq!(rebuilt, None);
        assert_eq!(index(), second);
    }
}
