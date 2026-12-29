//! Named lists and what goes on each of them.

use std::fmt;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::ranges::{IpRangeAccumulator, IpRanges};
use crate::source::ListType;

const MAX_NAME_LENGTH: usize = 32;

/// The name of a generated list, which is also its file name without the extension.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(try_from = "String")]
pub struct ListName(String);

impl ListName {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name of the list's file.
    pub fn file_name(&self) -> String {
        format!("{self}.txt")
    }
}

impl TryFrom<String> for ListName {
    type Error = String;

    /// Accept what cidrwall accepts, so that both can use the same names.
    fn try_from(name: String) -> Result<Self, Self::Error> {
        let valid = name.len() <= MAX_NAME_LENGTH
            && name.starts_with(|first: char| first.is_ascii_lowercase())
            && name
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
        if valid {
            Ok(Self(name))
        } else {
            Err(format!(
                "invalid list name {name:?}: use 1 to {MAX_NAME_LENGTH} of a-z, 0-9, _ and -, starting with a letter"
            ))
        }
    }
}

impl fmt::Display for ListName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Format list names for a message; `None` stands for every list.
pub fn describe(lists: Option<&[ListName]>) -> String {
    lists.map_or_else(
        || "every list".to_string(),
        |lists| {
            let names: Vec<_> = lists.iter().map(ListName::as_str).collect();
            names.join(", ")
        },
    )
}

#[derive(Debug, Clone)]
struct ListAccumulator {
    name: ListName,
    blocked: IpRangeAccumulator,
    allowed: IpRangeAccumulator,
}

/// Collects blocked and allowed networks for every configured list.
#[derive(Debug, Clone)]
pub struct ListAccumulators(Vec<ListAccumulator>);

/// The accumulators that one source adds its networks to.
pub struct Targets<'a>(Vec<&'a mut IpRangeAccumulator>);

impl ListAccumulators {
    pub fn new(names: &[ListName]) -> Self {
        Self(
            names
                .iter()
                .map(|name| ListAccumulator {
                    name: name.clone(),
                    blocked: IpRangeAccumulator::new(),
                    allowed: IpRangeAccumulator::new(),
                })
                .collect(),
        )
    }

    /// Select where a source's networks go; without `lists` that is every list.
    pub fn select(&mut self, list_type: ListType, lists: Option<&[ListName]>) -> Targets<'_> {
        Targets(
            self.0
                .iter_mut()
                .filter(|list| lists.is_none_or(|lists| lists.contains(&list.name)))
                .map(|list| match list_type {
                    ListType::Blocklist => &mut list.blocked,
                    ListType::Allowlist => &mut list.allowed,
                })
                .collect(),
        )
    }

    /// Merge the lists one at a time, so that finished ones can be dropped before the next.
    pub fn into_ranges(self) -> impl Iterator<Item = (ListName, IpRanges)> {
        self.0.into_iter().map(|list| {
            let allowed = list.allowed.finalize();
            (list.name, list.blocked.finalize().subtract(&allowed))
        })
    }
}

impl Targets<'_> {
    pub fn add(&mut self, entry: IpNet) {
        for target in &mut self.0 {
            target.add(entry);
        }
    }

    pub fn append(&mut self, entries: IpRangeAccumulator) {
        if let Some((last, others)) = self.0.split_last_mut() {
            for target in others {
                target.append(entries.clone());
            }
            last.append(entries);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{lists, net};

    #[test]
    fn accepts_only_names_that_cidrwall_accepts() {
        for name in ["a", "hostile", "other-2", "a_b", &"a".repeat(32)] {
            assert!(ListName::try_from(name.to_string()).is_ok(), "{name}");
        }
        for name in [
            "",
            "2nd",
            "-a",
            "_a",
            "Upper",
            "a.b",
            "a/b",
            "../a",
            "a b",
            "é",
            &"a".repeat(33),
        ] {
            assert!(ListName::try_from(name.to_string()).is_err(), "{name}");
        }
    }

    #[test]
    fn routes_networks_to_the_selected_lists() {
        let names = lists(&["a", "b", "c"]).unwrap();
        let mut ranges = ListAccumulators::new(&names);
        let only = |names: &[&str]| lists(names);
        ranges
            .select(ListType::Blocklist, only(&["a", "b"]).as_deref())
            .add(net("192.0.2.0/24"));
        ranges
            .select(ListType::Blocklist, None)
            .add(net("198.51.100.0/24"));
        let mut entries = IpRangeAccumulator::new();
        entries.add(net("203.0.113.0/24"));
        ranges
            .select(ListType::Blocklist, only(&["b", "c"]).as_deref())
            .append(entries);
        ranges
            .select(ListType::Allowlist, only(&["b"]).as_deref())
            .add(net("192.0.2.0/25"));
        ranges
            .select(ListType::Allowlist, None)
            .add(net("198.51.100.0/25"));

        let result: Vec<_> = ranges
            .into_ranges()
            .map(|(name, ranges)| {
                let networks: Vec<_> = ranges.ipv4_networks().map(|net| net.to_string()).collect();
                (name.to_string(), networks.join(" "))
            })
            .collect();
        let expected = [
            ("a", "192.0.2.0/24 198.51.100.128/25"),
            ("b", "192.0.2.128/25 198.51.100.128/25 203.0.113.0/24"),
            ("c", "198.51.100.128/25 203.0.113.0/24"),
        ];
        assert_eq!(
            result,
            expected.map(|(name, networks)| (name.to_string(), networks.to_string()))
        );
    }
}
