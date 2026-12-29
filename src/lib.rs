//! Blocklist retrieval, merging, and output generation.

#[cfg(feature = "api")]
pub mod api;
pub mod config;
pub mod dns;
pub mod generation;
pub mod geoip;
pub mod lists;
pub mod lookup;
pub mod offline;
pub mod output;
pub mod ranges;
pub mod schedule;
pub mod source;
pub mod state;
pub mod status;
pub mod storage;

#[cfg(test)]
pub(crate) mod test_support;
