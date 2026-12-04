//! Store UI view-models / intents. No sockets, no filesystem brokers.
#![forbid(unsafe_code)]

use plna_pkg::{Abi, CatalogEntry};
use plna_store_core::StoreMode;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StoreIntent {
    RefreshCatalog,
    Install { package_id: String, version: String },
    Remove { package_id: String },
    PublishLocal { path: String },
    SyncRemote,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogRow {
    pub id: String,
    pub version: String,
    pub abi: Abi,
    pub publisher: String,
    pub installed: bool,
}

impl From<&CatalogEntry> for CatalogRow {
    fn from(e: &CatalogEntry) -> Self {
        Self {
            id: e.id.clone(),
            version: e.version.clone(),
            abi: e.abi,
            publisher: e.publisher.clone(),
            installed: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreUiState {
    pub mode: StoreMode,
    pub site_id: String,
    pub rows: Vec<CatalogRow>,
    pub status_line: String,
}

impl StoreUiState {
    pub fn blank(mode: StoreMode) -> Self {
        Self {
            mode,
            site_id: String::new(),
            rows: vec![],
            status_line: "unenrolled".into(),
        }
    }

    /// Hub-only intents are rejected on Terminal UI (fail closed in presenter).
    pub fn intent_allowed(&self, intent: &StoreIntent) -> bool {
        match (self.mode, intent) {
            (StoreMode::Terminal, StoreIntent::PublishLocal { .. }) => false,
            (StoreMode::Terminal, StoreIntent::SyncRemote) => false,
            (StoreMode::Hub, StoreIntent::Install { .. }) => true,
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_cannot_publish() {
        let s = StoreUiState::blank(StoreMode::Terminal);
        assert!(!s.intent_allowed(&StoreIntent::PublishLocal {
            path: "/tmp/x".into()
        }));
        assert!(!s.intent_allowed(&StoreIntent::SyncRemote));
        assert!(s.intent_allowed(&StoreIntent::RefreshCatalog));
    }
}
