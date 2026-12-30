pub mod engine_config;
pub mod happ;
pub mod ipc;
pub mod journal;
pub mod notify;
pub mod report;
pub mod secret;
pub mod settings;
pub mod supervisor;
pub mod uplink;
pub mod view;
pub mod win;

/// Unix UTC milliseconds.
pub type Millis = u64;

#[cfg(test)]
pub(crate) mod test_util {
    use std::path::PathBuf;

    pub const JOURNAL_EVENTS: &str = include_str!("../../../fixtures/journal-events.tsv");

    pub fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    pub fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(repo_root().join("rust/fixtures").join(name)).unwrap()
    }
}
