//! Linear tactic classifier (logistic regression) loaded from JSON.
//! The file format is documented in `README.md` ("Classifier format").

use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use indexmap::IndexMap;
use serde::Deserialize;

/// How linear scores become class probabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbaMode {
    /// Two classes, one score row: `[1 - σ(z), σ(z)]`.
    Binary,
    /// One-vs-rest: `σ(z_k)` normalised to sum to 1.
    Ovr,
    /// Softmax over all scores.
    Multinomial,
}

#[derive(Debug, Deserialize)]
pub struct IntentClassifier {
    format: String,
    mode: ProbaMode,
    /// Tactic ids, one per probability column.
    classes: Vec<String>,
    coef: Vec<Vec<f64>>,
    intercept: Vec<f64>,
}

pub struct Prediction {
    pub tactic_id: String,
    pub confidence: f64,
    /// Probability per tactic, in class order.
    pub distribution: IndexMap<String, f64>,
}

const FORMAT: &str = "blackspider-linear-v1";

fn sigmoid(z: f64) -> f64 {
    1.0 / (1.0 + (-z).exp())
}

impl IntentClassifier {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading classifier {}", path.display()))?;
        Self::from_json(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let c: Self = serde_json::from_str(text)?;
        c.validate()?;
        Ok(c)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.format == FORMAT, "unsupported classifier format {:?}", self.format);
        let rows = match self.mode {
            ProbaMode::Binary => 1,
            ProbaMode::Ovr | ProbaMode::Multinomial => self.classes.len(),
        };
        if self.mode == ProbaMode::Binary && self.classes.len() != 2 {
            bail!("binary mode needs exactly 2 classes, got {}", self.classes.len());
        }
        ensure!(!self.classes.is_empty(), "classifier has no classes");
        ensure!(self.coef.len() == rows, "expected {rows} coef rows, got {}", self.coef.len());
        ensure!(self.intercept.len() == rows, "expected {rows} intercepts, got {}", self.intercept.len());
        let dim = self.coef[0].len();
        ensure!(self.coef.iter().all(|r| r.len() == dim), "ragged coef matrix");
        Ok(())
    }

    pub fn n_features(&self) -> usize {
        self.coef[0].len()
    }

    pub fn predict_proba(&self, embedding: &[f32]) -> Result<Vec<f64>> {
        ensure!(
            embedding.len() == self.n_features(),
            "embedding has {} dims, classifier expects {}",
            embedding.len(),
            self.n_features()
        );
        let scores: Vec<f64> = self
            .coef
            .iter()
            .zip(&self.intercept)
            .map(|(row, b)| row.iter().zip(embedding).map(|(w, &x)| w * f64::from(x)).sum::<f64>() + b)
            .collect();

        Ok(match self.mode {
            ProbaMode::Binary => {
                let p = sigmoid(scores[0]);
                vec![1.0 - p, p]
            }
            ProbaMode::Ovr => {
                let p: Vec<f64> = scores.iter().map(|&z| sigmoid(z)).collect();
                let sum: f64 = p.iter().sum();
                p.into_iter().map(|x| x / sum).collect()
            }
            ProbaMode::Multinomial => {
                let max = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let exp: Vec<f64> = scores.iter().map(|&z| (z - max).exp()).collect();
                let sum: f64 = exp.iter().sum();
                exp.into_iter().map(|x| x / sum).collect()
            }
        })
    }

    pub fn predict(&self, embedding: &[f32]) -> Result<Prediction> {
        let probs = self.predict_proba(embedding)?;
        // On ties the first maximum wins.
        let (best, &confidence) = probs
            .iter()
            .enumerate()
            .fold((0, &probs[0]), |acc, (i, p)| if *p > *acc.1 { (i, p) } else { acc });
        Ok(Prediction {
            tactic_id: self.classes[best].clone(),
            confidence,
            distribution: self.classes.iter().cloned().zip(probs).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(mode: &str, classes: &[&str], coef: &str, intercept: &str) -> Result<IntentClassifier> {
        IntentClassifier::from_json(&format!(
            r#"{{"format":"{FORMAT}","mode":"{mode}","classes":{classes:?},"coef":{coef},"intercept":{intercept}}}"#
        ))
    }

    #[test]
    fn multinomial_is_softmax() {
        let m = model("multinomial", &["A", "B", "C"], "[[1,0],[0,1],[0,0]]", "[0,0,0]").unwrap();
        let p = m.predict(&[2.0, 0.0]).unwrap();
        let e2 = 2f64.exp();
        assert_eq!(p.tactic_id, "A");
        assert!((p.confidence - e2 / (e2 + 2.0)).abs() < 1e-12);
        assert!((p.distribution.values().sum::<f64>() - 1.0).abs() < 1e-12);
        assert_eq!(p.distribution.keys().collect::<Vec<_>>(), ["A", "B", "C"]);
    }

    #[test]
    fn ovr_normalises_sigmoids() {
        let m = model("ovr", &["A", "B"], "[[1],[-1]]", "[0,0]").unwrap();
        let p = m.predict_proba(&[1.0]).unwrap();
        let (a, b) = (sigmoid(1.0), sigmoid(-1.0));
        assert!((p[0] - a / (a + b)).abs() < 1e-12);
        assert!((p[1] - b / (a + b)).abs() < 1e-12);
    }

    #[test]
    fn binary_uses_single_row() {
        let m = model("binary", &["A", "B"], "[[1]]", "[0.5]").unwrap();
        let p = m.predict(&[1.0]).unwrap();
        assert_eq!(p.tactic_id, "B");
        assert!((p.confidence - sigmoid(1.5)).abs() < 1e-12);
    }

    #[test]
    fn rejects_bad_shapes_and_dims() {
        assert!(model("multinomial", &["A", "B"], "[[1]]", "[0,0]").is_err());
        assert!(model("binary", &["A", "B", "C"], "[[1]]", "[0]").is_err());
        let m = model("multinomial", &["A", "B"], "[[1],[2]]", "[0,0]").unwrap();
        assert!(m.predict(&[1.0, 2.0]).is_err());
    }
}
