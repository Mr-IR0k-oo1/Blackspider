//! Tactic transition probabilities.

use std::path::Path;

use anyhow::{Context, Result};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NextTactic {
    pub tactic_id: String,
    pub probability: f64,
}

pub struct TransitionModel {
    matrix: IndexMap<String, IndexMap<String, f64>>,
}

impl TransitionModel {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading transition matrix {}", path.display()))?;
        Self::from_json(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn from_json(text: &str) -> Result<Self> {
        Ok(Self { matrix: serde_json::from_str(text)? })
    }

    /// Top-k most likely next tactics, highest first. Ties keep file order,
    /// via a stable sort.
    pub fn next_tactics(&self, current: &str, top_k: usize) -> Vec<NextTactic> {
        let Some(row) = self.matrix.get(current) else {
            return Vec::new();
        };
        let mut items: Vec<_> = row.iter().collect();
        items.sort_by(|a, b| b.1.total_cmp(a.1));
        items
            .into_iter()
            .take(top_k)
            .map(|(id, &p)| NextTactic { tactic_id: id.clone(), probability: p })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MATRIX: &str = r#"{
        "TA0007": {"TA0004": 0.2, "TA0002": 0.5, "TA0005": 0.2, "TA0011": 0.1},
        "TA0002": {}
    }"#;

    #[test]
    fn returns_top_k_sorted_with_stable_ties() {
        let m = TransitionModel::from_json(MATRIX).unwrap();
        let ids: Vec<_> = m.next_tactics("TA0007", 3).into_iter().map(|t| t.tactic_id).collect();
        assert_eq!(ids, ["TA0002", "TA0004", "TA0005"]);
    }

    #[test]
    fn unknown_or_empty_rows_yield_nothing() {
        let m = TransitionModel::from_json(MATRIX).unwrap();
        assert!(m.next_tactics("TA9999", 3).is_empty());
        assert!(m.next_tactics("TA0002", 3).is_empty());
    }
}
