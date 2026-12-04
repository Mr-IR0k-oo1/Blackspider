//! MITRE ATT&CK STIX bundle loading and queries
//!
//! `IndexMap` keeps insertion order so iteration (and therefore which ten
//! techniques are reported per tactic) follows the bundle order.

use std::path::Path;

use anyhow::{Context, Result, bail};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::integrity::sha256_hex;

pub const PINNED_MITRE_VERSION: &str = "ATT&CK-Enterprise-Linux-v15.1";
pub const PINNED_MITRE_SHA256: &str = "87e8d93288938914e343a5327abf1f117fb45ed1986138888f3eb2bd3fad0c85";
const PINNED_MITRE_JSON: &str = include_str!("../data/mitre_attack_pinned_v15_1.json");

#[derive(Debug, Clone, Serialize)]
pub struct Tactic {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Technique {
    pub name: String,
    pub description: String,
    pub platforms: Vec<String>,
    pub is_subtechnique: bool,
    pub tactic_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TechniqueSummary {
    pub technique_id: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Default)]
pub struct MitreData {
    pub tactics: IndexMap<String, Tactic>,
    pub techniques: IndexMap<String, Technique>,
    pub technique_to_tactic: IndexMap<String, Vec<String>>,
}

fn str_field(obj: &Value, key: &str) -> String {
    obj.get(key).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn array_field<'a>(obj: &'a Value, key: &str) -> &'a [Value] {
    obj.get(key).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn is_type(obj: &Value, ty: &str) -> bool {
    obj.get("type").and_then(Value::as_str) == Some(ty)
}

/// First `external_id` starting with `prefix` (note "TA…" also matches "T").
fn external_id(obj: &Value, prefix: &str) -> Option<String> {
    array_field(obj, "external_references")
        .iter()
        .filter_map(|r| r.get("external_id").and_then(Value::as_str))
        .find(|id| id.starts_with(prefix))
        .map(str::to_owned)
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|x| x == item) {
        list.push(item.to_owned());
    }
}

impl MitreData {
    /// Loads BlackSpider's pinned, version-controlled ATT&CK Enterprise Linux slice
    /// and verifies its embedded SHA-256 digest before parsing (never uses a live feed).
    pub fn pinned() -> Result<Self> {
        let normalized = PINNED_MITRE_JSON.replace("\r\n", "\n");
        let digest = sha256_hex(normalized.as_bytes());
        if digest != PINNED_MITRE_SHA256 {
            bail!(
                "pinned MITRE ATT&CK bundle checksum mismatch: expected {}, got {digest}",
                PINNED_MITRE_SHA256
            );
        }
        let bundle: Value = serde_json::from_str(&normalized).context("parsing pinned MITRE bundle")?;
        Self::from_bundle(&bundle)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("MITRE file not found at {}", path.display()))?;
        let bundle: Value =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        Self::from_bundle(&bundle)
    }

    pub fn from_bundle(bundle: &Value) -> Result<Self> {
        if !is_type(bundle, "bundle") {
            bail!("Invalid MITRE STIX bundle format");
        }
        let objects = array_field(bundle, "objects");
        let mut data = Self::default();

        for obj in objects.iter().filter(|o| is_type(o, "x-mitre-tactic")) {
            if let Some(id) = external_id(obj, "TA") {
                data.tactics.insert(
                    id,
                    Tactic { name: str_field(obj, "name"), description: str_field(obj, "description") },
                );
            }
        }

        for obj in objects.iter().filter(|o| is_type(o, "attack-pattern")) {
            if obj.get("x_mitre_deprecated").and_then(Value::as_bool).unwrap_or(false) {
                continue;
            }
            let platforms: Vec<String> = array_field(obj, "x_mitre_platforms")
                .iter()
                .filter_map(|p| p.as_str().map(str::to_owned))
                .collect();
            if !platforms.iter().any(|p| p == "Linux") {
                continue;
            }
            let Some(id) = external_id(obj, "T") else { continue };
            data.techniques.insert(
                id,
                Technique {
                    name: str_field(obj, "name"),
                    description: str_field(obj, "description"),
                    platforms,
                    is_subtechnique: obj
                        .get("x_mitre_is_subtechnique")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    tactic_ids: Vec::new(),
                },
            );
        }

        // Technique → tactic via kill_chain_phases, matching phase names
        // against tactic names ("Privilege Escalation" → "privilege-escalation").
        for obj in objects.iter().filter(|o| is_type(o, "attack-pattern")) {
            let Some(technique_id) = external_id(obj, "T") else { continue };
            if !data.techniques.contains_key(&technique_id) {
                continue;
            }
            for phase in array_field(obj, "kill_chain_phases") {
                if phase.get("kill_chain_name").and_then(Value::as_str) != Some("mitre-attack") {
                    continue;
                }
                let phase_name = phase.get("phase_name").and_then(Value::as_str).unwrap_or_default();
                let Some(tactic_id) = data.tactic_id_for_phase(phase_name) else { continue };

                push_unique(&mut data.techniques[&technique_id].tactic_ids, &tactic_id);
                push_unique(
                    data.technique_to_tactic.entry(technique_id.clone()).or_default(),
                    &tactic_id,
                );
            }
        }

        Ok(data)
    }

    fn tactic_id_for_phase(&self, phase_name: &str) -> Option<String> {
        self.tactics
            .iter()
            .find(|(_, t)| t.name.to_lowercase().replace(' ', "-") == phase_name)
            .map(|(id, _)| id.clone())
    }

    pub fn techniques_by_tactic(&self, tactic_id: &str) -> Vec<TechniqueSummary> {
        self.technique_to_tactic
            .iter()
            .filter(|(_, tactics)| tactics.iter().any(|t| t == tactic_id))
            .filter_map(|(id, _)| {
                self.techniques.get(id).map(|t| TechniqueSummary {
                    technique_id: id.clone(),
                    name: t.name.clone(),
                    description: t.description.clone(),
                })
            })
            .collect()
    }

    pub fn tactics_for_technique(&self, technique_id: &str) -> &[String] {
        self.technique_to_tactic.get(technique_id).map_or(&[], Vec::as_slice)
    }

    pub fn has_tactic(&self, tactic_id: &str) -> bool {
        self.tactics.contains_key(tactic_id)
    }

    pub fn has_technique(&self, technique_id: &str) -> bool {
        self.techniques.contains_key(technique_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ext(id: &str) -> Value {
        json!([{ "source_name": "mitre-attack", "external_id": id }])
    }

    fn bundle() -> Value {
        json!({
            "type": "bundle",
            "objects": [
                { "type": "x-mitre-tactic", "id": "x1", "name": "Discovery",
                  "description": "find things", "external_references": ext("TA0007") },
                { "type": "x-mitre-tactic", "id": "x2", "name": "Privilege Escalation",
                  "external_references": ext("TA0004") },
                { "type": "attack-pattern", "id": "a1", "name": "System Owner/User Discovery",
                  "description": "whoami", "x_mitre_platforms": ["Linux", "macOS"],
                  "external_references": ext("T1033"),
                  "kill_chain_phases": [
                      { "kill_chain_name": "mitre-attack", "phase_name": "discovery" },
                      { "kill_chain_name": "mitre-attack", "phase_name": "discovery" },
                      { "kill_chain_name": "other", "phase_name": "privilege-escalation" }
                  ] },
                { "type": "attack-pattern", "id": "a2", "name": "Sudo", "x_mitre_platforms": ["Linux"],
                  "x_mitre_is_subtechnique": true, "external_references": ext("T1548.003"),
                  "kill_chain_phases": [
                      { "kill_chain_name": "mitre-attack", "phase_name": "privilege-escalation" }
                  ] },
                { "type": "attack-pattern", "id": "a3", "name": "Windows only",
                  "x_mitre_platforms": ["Windows"], "external_references": ext("T9001"),
                  "kill_chain_phases": [{ "kill_chain_name": "mitre-attack", "phase_name": "discovery" }] },
                { "type": "attack-pattern", "id": "a4", "name": "Old", "x_mitre_deprecated": true,
                  "x_mitre_platforms": ["Linux"], "external_references": ext("T9002"),
                  "kill_chain_phases": [{ "kill_chain_name": "mitre-attack", "phase_name": "discovery" }] }
            ]
        })
    }

    #[test]
    fn extracts_tactics_and_linux_techniques() {
        let d = MitreData::from_bundle(&bundle()).unwrap();
        assert_eq!(d.tactics.keys().collect::<Vec<_>>(), ["TA0007", "TA0004"]);
        assert_eq!(d.techniques.keys().collect::<Vec<_>>(), ["T1033", "T1548.003"]);
        assert!(d.techniques["T1548.003"].is_subtechnique);
        assert_eq!(d.tactics["TA0004"].description, "");
    }

    #[test]
    fn maps_techniques_to_tactics_without_duplicates() {
        let d = MitreData::from_bundle(&bundle()).unwrap();
        assert_eq!(d.tactics_for_technique("T1033"), ["TA0007"]);
        assert_eq!(d.techniques["T1033"].tactic_ids, ["TA0007"]);
        assert_eq!(d.tactics_for_technique("T1548.003"), ["TA0004"]);
        assert!(d.tactics_for_technique("T9001").is_empty());
    }

    #[test]
    fn lists_techniques_for_a_tactic() {
        let d = MitreData::from_bundle(&bundle()).unwrap();
        let t = d.techniques_by_tactic("TA0007");
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].technique_id, "T1033");
        assert_eq!(t[0].description, "whoami");
        assert!(d.techniques_by_tactic("TA9999").is_empty());
    }

    #[test]
    fn rejects_non_bundles() {
        assert!(MitreData::from_bundle(&json!({ "type": "nope" })).is_err());
    }

    #[test]
    fn pinned_mitre_bundle_verifies_sha256_and_loads_cleanly() {
        let m = MitreData::pinned().unwrap();
        assert!(m.has_tactic("TA0006"));
        assert!(m.has_tactic("TA0007"));
        assert!(m.has_tactic("TA0040"));
        assert!(m.has_technique("T1110.003"));
        assert!(m.has_technique("T1053.003"));
        assert!(m.has_technique("T1021.004"));
        assert!(m.has_technique("T1485"));
    }
}
