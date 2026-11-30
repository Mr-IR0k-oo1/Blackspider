//! Session-aware intent pipeline.
//!
//! Command → embedding → classifier → transition prediction → MITRE lookup.

use anyhow::Result;
use indexmap::IndexMap;
use serde::Serialize;

use crate::classifier::IntentClassifier;
use crate::embedding::EmbeddingModel;
use crate::mitre::{MitreData, TechniqueSummary};
use crate::session::SessionManager;
use crate::transition::{NextTactic, TransitionModel};

pub trait Embedder {
    fn encode(&self, text: &str) -> Result<Vec<f32>>;
}

impl Embedder for EmbeddingModel {
    fn encode(&self, text: &str) -> Result<Vec<f32>> {
        EmbeddingModel::encode(self, text)
    }
}

/// Field order is the JSONL schema; keep it stable for downstream consumers.
#[derive(Debug, Serialize)]
pub struct Analysis {
    pub session_id: String,
    pub input_command: String,
    pub previous_tactic: Option<String>,
    pub predicted_tactic_id: String,
    pub predicted_tactic_name: Option<String>,
    pub confidence: f64,
    pub likely_next_tactics: Vec<NextTactic>,
    pub possible_techniques: Vec<TechniqueSummary>,
    pub session_progression: Vec<String>,
    /// Written only to the full log, not the summary.
    #[serde(skip)]
    pub all_tactic_probabilities: IndexMap<String, f64>,
}

pub struct IntentService<E> {
    mitre: MitreData,
    embedder: E,
    classifier: IntentClassifier,
    transitions: TransitionModel,
    sessions: SessionManager,
}

const NEXT_TACTICS: usize = 3;
const MAX_TECHNIQUES: usize = 10;

fn round4(x: f64) -> f64 {
    (x * 1e4).round() / 1e4
}

impl<E: Embedder> IntentService<E> {
    pub fn new(mitre: MitreData, embedder: E, classifier: IntentClassifier, transitions: TransitionModel) -> Self {
        Self { mitre, embedder, classifier, transitions, sessions: SessionManager::default() }
    }

    pub fn analyze_command(&mut self, session_id: &str, command: &str) -> Result<Analysis> {
        let previous_tactic = self.sessions.last_tactic(session_id).map(str::to_owned);

        // One embedding serves both the prediction and the full distribution.
        let embedding = self.embedder.encode(command)?;
        let prediction = self.classifier.predict(&embedding)?;
        let tactic = prediction.tactic_id;

        self.sessions.update_session(session_id, &tactic);

        let mut techniques = self.mitre.techniques_by_tactic(&tactic);
        techniques.truncate(MAX_TECHNIQUES);

        Ok(Analysis {
            session_id: session_id.to_owned(),
            input_command: command.to_owned(),
            previous_tactic,
            predicted_tactic_name: self.mitre.tactics.get(&tactic).map(|t| t.name.clone()),
            confidence: round4(prediction.confidence),
            likely_next_tactics: self.transitions.next_tactics(&tactic, NEXT_TACTICS),
            possible_techniques: techniques,
            session_progression: self.sessions.full_session(session_id).to_vec(),
            all_tactic_probabilities: prediction.distribution,
            predicted_tactic_id: tactic,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Maps "whoami"-like commands to [1, 0] and everything else to [0, 1].
    struct FakeEmbedder;
    impl Embedder for FakeEmbedder {
        fn encode(&self, text: &str) -> Result<Vec<f32>> {
            Ok(if text.starts_with("who") { vec![1.0, 0.0] } else { vec![0.0, 1.0] })
        }
    }

    fn service() -> IntentService<FakeEmbedder> {
        let mitre = MitreData::from_bundle(&json!({
            "type": "bundle",
            "objects": [
                { "type": "x-mitre-tactic", "name": "Discovery",
                  "external_references": [{ "external_id": "TA0007" }] },
                { "type": "attack-pattern", "name": "Owner Discovery", "description": "d",
                  "x_mitre_platforms": ["Linux"], "external_references": [{ "external_id": "T1033" }],
                  "kill_chain_phases": [{ "kill_chain_name": "mitre-attack", "phase_name": "discovery" }] }
            ]
        }))
        .unwrap();
        let classifier = IntentClassifier::from_json(
            r#"{"format":"blackspider-linear-v1","mode":"multinomial","classes":["TA0007","TA0002"],
                "coef":[[5,0],[0,5]],"intercept":[0,0]}"#,
        )
        .unwrap();
        let transitions = TransitionModel::from_json(r#"{"TA0007":{"TA0002":0.7,"TA0004":0.3}}"#).unwrap();
        IntentService::new(mitre, FakeEmbedder, classifier, transitions)
    }

    #[test]
    fn analyzes_and_tracks_session() {
        let mut s = service();

        let a = s.analyze_command("live", "whoami").unwrap();
        assert_eq!(a.predicted_tactic_id, "TA0007");
        assert_eq!(a.predicted_tactic_name.as_deref(), Some("Discovery"));
        assert_eq!(a.previous_tactic, None);
        assert_eq!(a.likely_next_tactics[0].tactic_id, "TA0002");
        assert_eq!(a.possible_techniques[0].technique_id, "T1033");
        assert_eq!(a.confidence, round4(a.all_tactic_probabilities["TA0007"]));

        let b = s.analyze_command("live", "bash x.sh").unwrap();
        assert_eq!(b.predicted_tactic_id, "TA0002");
        assert_eq!(b.predicted_tactic_name, None);
        assert_eq!(b.previous_tactic.as_deref(), Some("TA0007"));
        assert_eq!(b.session_progression, ["TA0007", "TA0002"]);
        assert!(b.likely_next_tactics.is_empty());
    }

    #[test]
    fn summary_json_has_stable_shape() {
        let a = service().analyze_command("live", "whoami").unwrap();
        let v = serde_json::to_value(&a).unwrap();
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            [
                "session_id", "input_command", "previous_tactic", "predicted_tactic_id",
                "predicted_tactic_name", "confidence", "likely_next_tactics",
                "possible_techniques", "session_progression"
            ]
        );
    }
}
