//! Pure-Rust training pipeline for BlackSpider's intent classifier and Markov transition model.
//!
//! Uses `EmbeddingModel` (Candle BERT) directly during training so training vectors match
//! production inference bit-for-bit, trains an L2-regularized multinomial logistic regression
//! model via Nesterov accelerated gradient with 5-fold stratified cross-validation, and fits
//! an empirical Laplace-smoothed tactic transition matrix from session trajectories.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::classifier::IntentClassifier;
use crate::embedding::EmbeddingModel;
use crate::intent::IntentService;
use crate::mitre::MitreData;
use crate::transition::TransitionModel;

pub const DEFAULT_CORPUS_JSONL: &str = include_str!("../data/intent_training_corpus.jsonl");
const PINNED_MITRE_JSON: &str = include_str!("../data/mitre_attack_pinned_v15_1.json");
const LAMBDA_CANDIDATES: &[f64] = &[1e-4, 5e-4, 1e-3, 5e-3, 1e-2, 5e-2];
const CV_FOLDS: usize = 5;

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CorpusLine {
    Command { tactic: String, cmd: String },
    Session { tactics: Vec<String> },
}

#[derive(Debug, Clone)]
pub struct TrainingExample {
    pub tactic: String,
    pub cmd: String,
}

#[derive(Debug, Clone)]
pub struct ParsedCorpus {
    pub examples: Vec<TrainingExample>,
    pub sessions: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassMetrics {
    pub tactic_id: String,
    pub support: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrainingReport {
    pub examples_total: usize,
    pub sessions_total: usize,
    pub embedding_dim: usize,
    pub classes: Vec<String>,
    pub selected_l2_lambda: f64,
    pub cv_folds: usize,
    pub cv_accuracy: f64,
    pub cv_macro_f1: f64,
    pub train_accuracy: f64,
    pub per_class_cv: Vec<ClassMetrics>,
    pub classifier_path: String,
    pub transition_matrix_path: String,
    pub mitre_bundle_path: String,
    pub smoke_predictions: Vec<SmokePrediction>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmokePrediction {
    pub command: String,
    pub predicted_tactic_id: String,
    pub predicted_tactic_name: Option<String>,
    pub confidence: f64,
}

#[derive(Debug, Serialize)]
struct ClassifierArtifact {
    format: &'static str,
    mode: &'static str,
    classes: Vec<String>,
    coef: Vec<Vec<f64>>,
    intercept: Vec<f64>,
}

#[derive(Debug, Clone)]
pub struct TrainConfig {
    pub corpus_path: Option<PathBuf>,
    pub model_dir: PathBuf,
    pub out_classifier: PathBuf,
    pub out_transitions: PathBuf,
    pub out_mitre: PathBuf,
}

pub fn parse_corpus(text: &str) -> Result<ParsedCorpus> {
    let mut examples = Vec::new();
    let mut sessions = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let rec: CorpusLine = serde_json::from_str(trimmed)
            .with_context(|| format!("parsing corpus line {}", idx + 1))?;
        match rec {
            CorpusLine::Command { tactic, cmd } => {
                ensure!(!tactic.trim().is_empty(), "empty tactic on line {}", idx + 1);
                ensure!(!cmd.trim().is_empty(), "empty cmd on line {}", idx + 1);
                examples.push(TrainingExample { tactic, cmd });
            }
            CorpusLine::Session { tactics } => {
                if tactics.len() >= 2 {
                    sessions.push(tactics);
                }
            }
        }
    }
    ensure!(!examples.is_empty(), "training corpus contains no command examples");
    Ok(ParsedCorpus { examples, sessions })
}

struct LinearWeights {
    coef: Vec<Vec<f64>>,
    intercept: Vec<f64>,
}

fn softmax_into(logits: &[f64], probs: &mut [f64]) {
    let max = logits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let mut sum = 0.0;
    for (p, &z) in probs.iter_mut().zip(logits) {
        let e = (z - max).exp();
        *p = e;
        sum += e;
    }
    let inv = 1.0 / sum.max(1e-15);
    for p in probs.iter_mut() {
        *p *= inv;
    }
}

fn eval_loss_only(
    w: &[Vec<f64>],
    b: &[f64],
    features: &[Vec<f64>],
    labels: &[usize],
    l2_lambda: f64,
) -> f64 {
    let n_classes = w.len();
    let mut logits = vec![0.0_f64; n_classes];
    let mut probs = vec![0.0_f64; n_classes];
    let mut data_loss = 0.0;
    for (x, &y_true) in features.iter().zip(labels) {
        for c in 0..n_classes {
            let mut z = b[c];
            for (wj, &xj) in w[c].iter().zip(x) {
                z += wj * xj;
            }
            logits[c] = z;
        }
        softmax_into(&logits, &mut probs);
        data_loss -= probs[y_true].max(1e-15).ln();
    }
    let reg_loss: f64 = w
        .iter()
        .flat_map(|row| row.iter())
        .map(|&v| 0.5 * l2_lambda * v * v)
        .sum();
    data_loss / (features.len() as f64) + reg_loss
}

/// Fits L2-regularized multinomial logistic regression via FISTA with Armijo backtracking
/// and gradient-based adaptive restart.
fn fit_multinomial_logistic(
    features: &[Vec<f64>],
    labels: &[usize],
    n_classes: usize,
    l2_lambda: f64,
    max_iters: usize,
) -> Result<LinearWeights> {
    ensure!(!features.is_empty(), "cannot train on empty dataset");
    let n = features.len();
    let dim = features[0].len();
    ensure!(dim > 0, "feature dimension must be > 0");
    ensure!(labels.len() == n, "feature/label count mismatch");

    let mut w = vec![vec![0.0_f64; dim]; n_classes];
    let mut b = vec![0.0_f64; n_classes];
    let mut y_w = w.clone();
    let mut y_b = b.clone();
    let mut w_next = w.clone();
    let mut b_next = b.clone();

    let mut grad_w = vec![vec![0.0_f64; dim]; n_classes];
    let mut grad_b = vec![0.0_f64; n_classes];
    let mut logits = vec![0.0_f64; n_classes];
    let mut probs = vec![0.0_f64; n_classes];

    let inv_n = 1.0 / (n as f64);
    let mut lr = 4.0_f64;
    let mut t = 1.0_f64;

    for _iter in 0..max_iters {
        for row in &mut grad_w {
            row.fill(0.0);
        }
        grad_b.fill(0.0);
        let mut data_loss = 0.0;

        for (x, &y_true) in features.iter().zip(labels) {
            for c in 0..n_classes {
                let mut z = y_b[c];
                for (wj, &xj) in y_w[c].iter().zip(x) {
                    z += wj * xj;
                }
                logits[c] = z;
            }
            softmax_into(&logits, &mut probs);
            data_loss -= probs[y_true].max(1e-15).ln();

            for c in 0..n_classes {
                let err = probs[c] - if c == y_true { 1.0 } else { 0.0 };
                grad_b[c] += err * inv_n;
                let gw_c = &mut grad_w[c];
                for (j, &xj) in x.iter().enumerate() {
                    gw_c[j] += err * xj * inv_n;
                }
            }
        }

        let mut reg_loss = 0.0;
        let mut grad_norm_sq = 0.0;
        for c in 0..n_classes {
            grad_norm_sq += grad_b[c] * grad_b[c];
            for j in 0..dim {
                let weight = y_w[c][j];
                reg_loss += 0.5 * l2_lambda * weight * weight;
                grad_w[c][j] += l2_lambda * weight;
                grad_norm_sq += grad_w[c][j] * grad_w[c][j];
            }
        }
        let loss_y = data_loss * inv_n + reg_loss;
        if grad_norm_sq < 1e-10 {
            w = y_w;
            b = y_b;
            break;
        }

        // Backtracking Armijo line search from (y_w, y_b).
        let mut step = (lr * 1.25).min(8.0);
        for _ in 0..24 {
            for c in 0..n_classes {
                b_next[c] = y_b[c] - step * grad_b[c];
                for j in 0..dim {
                    w_next[c][j] = y_w[c][j] - step * grad_w[c][j];
                }
            }
            let cand_loss = eval_loss_only(&w_next, &b_next, features, labels, l2_lambda);
            if cand_loss <= loss_y - 0.5 * step * grad_norm_sq {
                break;
            }
            step *= 0.5;
        }
        lr = step.max(1e-4);

        // Gradient-based adaptive restart: reset momentum if gradient opposes step direction.
        let mut dot = 0.0;
        for c in 0..n_classes {
            dot += (y_b[c] - b_next[c]) * (b_next[c] - b[c]);
            for j in 0..dim {
                dot += (y_w[c][j] - w_next[c][j]) * (w_next[c][j] - w[c][j]);
            }
        }

        if dot > 0.0 {
            t = 1.0;
            y_w = w_next.clone();
            y_b = b_next.clone();
        } else {
            let t_next = 0.5 * (1.0 + (1.0 + 4.0 * t * t).sqrt());
            let beta = (t - 1.0) / t_next;
            for c in 0..n_classes {
                y_b[c] = b_next[c] + beta * (b_next[c] - b[c]);
                for j in 0..dim {
                    y_w[c][j] = w_next[c][j] + beta * (w_next[c][j] - w[c][j]);
                }
            }
            t = t_next;
        }

        std::mem::swap(&mut w, &mut w_next);
        std::mem::swap(&mut b, &mut b_next);
    }

    Ok(LinearWeights { coef: w, intercept: b })
}

fn predict_class(weights: &LinearWeights, x: &[f64]) -> usize {
    let mut best = 0usize;
    let mut best_z = f64::NEG_INFINITY;
    for (c, (row, &bias)) in weights.coef.iter().zip(&weights.intercept).enumerate() {
        let mut z = bias;
        for (w, &xj) in row.iter().zip(x) {
            z += w * xj;
        }
        if z > best_z {
            best_z = z;
            best = c;
        }
    }
    best
}

fn compute_metrics(
    classes: &[String],
    y_true: &[usize],
    y_pred: &[usize],
) -> (f64, f64, Vec<ClassMetrics>) {
    let k = classes.len();
    let mut tp = vec![0usize; k];
    let mut fp = vec![0usize; k];
    let mut fn_ = vec![0usize; k];
    let mut correct = 0usize;

    for (&yt, &yp) in y_true.iter().zip(y_pred) {
        if yt == yp {
            correct += 1;
            tp[yt] += 1;
        } else {
            fp[yp] += 1;
            fn_[yt] += 1;
        }
    }

    let mut per_class = Vec::with_capacity(k);
    let mut f1_sum = 0.0;
    for c in 0..k {
        let support = tp[c] + fn_[c];
        let prec = if tp[c] + fp[c] > 0 {
            tp[c] as f64 / (tp[c] + fp[c]) as f64
        } else {
            0.0
        };
        let rec = if support > 0 {
            tp[c] as f64 / support as f64
        } else {
            0.0
        };
        let f1 = if prec + rec > 0.0 {
            2.0 * prec * rec / (prec + rec)
        } else {
            0.0
        };
        f1_sum += f1;
        per_class.push(ClassMetrics {
            tactic_id: classes[c].clone(),
            support,
            precision: round4(prec),
            recall: round4(rec),
            f1: round4(f1),
        });
    }

    let accuracy = if y_true.is_empty() {
        0.0
    } else {
        correct as f64 / y_true.len() as f64
    };
    let macro_f1 = if k == 0 { 0.0 } else { f1_sum / (k as f64) };
    (round4(accuracy), round4(macro_f1), per_class)
}

fn round4(x: f64) -> f64 {
    (x * 1e4).round() / 1e4
}

fn stratified_fold_assignments(labels: &[usize], n_classes: usize, folds: usize) -> Vec<usize> {
    let mut class_seen = vec![0usize; n_classes];
    let mut fold_of = vec![0usize; labels.len()];
    for (idx, &y) in labels.iter().enumerate() {
        fold_of[idx] = class_seen[y] % folds;
        class_seen[y] += 1;
    }
    fold_of
}

/// Builds a Laplace-smoothed Markov transition matrix over session tactic sequences.
pub fn build_transition_matrix(
    sessions: &[Vec<String>],
    classes: &[String],
) -> IndexMap<String, IndexMap<String, f64>> {
    let mut counts: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();
    for from in classes {
        let mut row = BTreeMap::new();
        for to in classes {
            // Mild Laplace smoothing prior, slightly preferring non-self transitions on unseen rows.
            let prior = if from == to { 0.15 } else { 0.25 };
            row.insert(to.clone(), prior);
        }
        counts.insert(from.clone(), row);
    }

    for seq in sessions {
        for pair in seq.windows(2) {
            let from = &pair[0];
            let to = &pair[1];
            if let Some(row) = counts.get_mut(from)
                && let Some(cell) = row.get_mut(to)
            {
                *cell += 1.0;
            }
        }
    }

    let mut out = IndexMap::new();
    for (from, row) in counts {
        let total: f64 = row.values().sum();
        let mut pairs: Vec<(String, f64)> = row
            .into_iter()
            .map(|(to, cnt)| (to, round4(cnt / total.max(1e-12))))
            .collect();
        pairs.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let norm_row: IndexMap<String, f64> = pairs.into_iter().collect();
        out.insert(from, norm_row);
    }
    out
}

fn write_pretty_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(value)?;
    fs::write(path, json).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Trains the Rust intent classifier + transition matrix and writes all `assets/` runtime artifacts.
pub fn train_intent_artifacts(cfg: &TrainConfig) -> Result<TrainingReport> {
    let corpus_text = match cfg.corpus_path.as_deref() {
        Some(path) => fs::read_to_string(path)
            .with_context(|| format!("reading corpus {}", path.display()))?,
        None => DEFAULT_CORPUS_JSONL.to_owned(),
    };
    let parsed = parse_corpus(&corpus_text)?;

    // Ensure MITRE STIX bundle exists at out_mitre before evaluating IntentService.
    if !cfg.out_mitre.exists() {
        if let Some(parent) = cfg.out_mitre.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&cfg.out_mitre, PINNED_MITRE_JSON)
            .with_context(|| format!("writing {}", cfg.out_mitre.display()))?;
    }
    let mitre = MitreData::load(&cfg.out_mitre)?;

    let embedder = EmbeddingModel::load(&cfg.model_dir)
        .with_context(|| format!("loading MiniLM model from {}", cfg.model_dir.display()))?;

    let mut class_set = BTreeMap::<String, usize>::new();
    for ex in &parsed.examples {
        if !class_set.contains_key(&ex.tactic) {
            let next = class_set.len();
            class_set.insert(ex.tactic.clone(), next);
        }
    }
    // Sort classes canonically by tactic ID (TA0002, TA0003, ...).
    let classes: Vec<String> = class_set.keys().cloned().collect();
    let class_to_idx: BTreeMap<String, usize> = classes
        .iter()
        .enumerate()
        .map(|(i, c)| (c.clone(), i))
        .collect();
    ensure!(classes.len() >= 2, "need at least 2 tactic classes to train");

    let mut features = Vec::with_capacity(parsed.examples.len());
    let mut labels = Vec::with_capacity(parsed.examples.len());
    for ex in &parsed.examples {
        let emb = embedder
            .encode(&ex.cmd)
            .with_context(|| format!("encoding command {:?}", ex.cmd))?;
        let vec_f64: Vec<f64> = emb.into_iter().map(f64::from).collect();
        features.push(vec_f64);
        labels.push(class_to_idx[&ex.tactic]);
    }
    let embedding_dim = features[0].len();

    let folds = CV_FOLDS.min(features.len());
    let fold_of = stratified_fold_assignments(&labels, classes.len(), folds);

    let mut best_lambda = LAMBDA_CANDIDATES[0];
    let mut best_macro_f1 = -1.0;
    let mut best_acc = -1.0;
    let mut best_per_class = Vec::new();

    for &lambda in LAMBDA_CANDIDATES {
        let mut oof_preds = vec![0usize; features.len()];
        for fold in 0..folds {
            let mut train_x = Vec::new();
            let mut train_y = Vec::new();
            for (i, (&x_fold, &y)) in fold_of.iter().zip(&labels).enumerate() {
                if x_fold != fold {
                    train_x.push(features[i].clone());
                    train_y.push(y);
                }
            }
            let weights = fit_multinomial_logistic(&train_x, &train_y, classes.len(), lambda, 1500)?;
            for (i, &x_fold) in fold_of.iter().enumerate() {
                if x_fold == fold {
                    oof_preds[i] = predict_class(&weights, &features[i]);
                }
            }
        }
        let (acc, macro_f1, per_class) = compute_metrics(&classes, &labels, &oof_preds);
        if macro_f1 > best_macro_f1 || ((macro_f1 - best_macro_f1).abs() < 1e-9 && acc > best_acc) {
            best_macro_f1 = macro_f1;
            best_acc = acc;
            best_lambda = lambda;
            best_per_class = per_class;
        }
    }

    // Refit final production weights on 100% of labeled examples with selected regularization.
    let final_weights = fit_multinomial_logistic(&features, &labels, classes.len(), best_lambda, 2000)?;
    let train_preds: Vec<usize> = features
        .iter()
        .map(|x| predict_class(&final_weights, x))
        .collect();
    let (train_accuracy, _, _) = compute_metrics(&classes, &labels, &train_preds);

    let artifact = ClassifierArtifact {
        format: "blackspider-linear-v1",
        mode: "multinomial",
        classes: classes.clone(),
        coef: final_weights.coef,
        intercept: final_weights.intercept,
    };
    write_pretty_json(&cfg.out_classifier, &artifact)?;
    let classifier = IntentClassifier::load(&cfg.out_classifier)?;

    let matrix = build_transition_matrix(&parsed.sessions, &classes);
    write_pretty_json(&cfg.out_transitions, &matrix)?;
    let transitions = TransitionModel::load(&cfg.out_transitions)?;

    // End-to-end Rust verification with IntentService.
    let mut service = IntentService::new(mitre, embedder, classifier, transitions);
    let smoke_cmds = [
        "whoami",
        "sudo -l",
        "cat /etc/shadow",
        "curl -s https://c2.attacker.example/beacon",
        "rm -rf /var/www/northstar-web/*",
    ];
    let mut smoke_predictions = Vec::new();
    for cmd in smoke_cmds {
        let a = service.analyze_command("train-smoke", cmd)?;
        if a.predicted_tactic_id.is_empty() {
            bail!("empty tactic prediction for {cmd}");
        }
        smoke_predictions.push(SmokePrediction {
            command: cmd.to_owned(),
            predicted_tactic_id: a.predicted_tactic_id,
            predicted_tactic_name: a.predicted_tactic_name,
            confidence: a.confidence,
        });
    }

    Ok(TrainingReport {
        examples_total: parsed.examples.len(),
        sessions_total: parsed.sessions.len(),
        embedding_dim,
        classes,
        selected_l2_lambda: best_lambda,
        cv_folds: folds,
        cv_accuracy: best_acc,
        cv_macro_f1: best_macro_f1,
        train_accuracy,
        per_class_cv: best_per_class,
        classifier_path: cfg.out_classifier.display().to_string(),
        transition_matrix_path: cfg.out_transitions.display().to_string(),
        mitre_bundle_path: cfg.out_mitre.display().to_string(),
        smoke_predictions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_corpus_covers_all_nine_tactics_and_sessions() {
        let parsed = parse_corpus(DEFAULT_CORPUS_JSONL).unwrap();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for ex in &parsed.examples {
            *counts.entry(ex.tactic.clone()).or_default() += 1;
        }
        assert_eq!(counts.len(), 9, "expected 9 Linux tactics, got {counts:?}");
        for (tactic, n) in &counts {
            assert!(*n >= 25, "tactic {tactic} has too few examples ({n})");
        }
        assert!(parsed.sessions.len() >= 10);
    }

    #[test]
    fn logistic_trainer_fits_separable_embeddings_and_roundtrips_json() {
        let features = vec![
            vec![1.0, 0.0, 0.0],
            vec![0.95, 0.05, 0.0],
            vec![0.0, 1.0, 0.0],
            vec![0.05, 0.95, 0.0],
            vec![0.0, 0.0, 1.0],
            vec![0.0, 0.05, 0.95],
        ];
        let labels = vec![0, 0, 1, 1, 2, 2];
        let weights = fit_multinomial_logistic(&features, &labels, 3, 1e-3, 1000).unwrap();
        for (x, &y) in features.iter().zip(&labels) {
            assert_eq!(predict_class(&weights, x), y);
        }

        let artifact = ClassifierArtifact {
            format: "blackspider-linear-v1",
            mode: "multinomial",
            classes: vec!["TA0002".into(), "TA0006".into(), "TA0007".into()],
            coef: weights.coef,
            intercept: weights.intercept,
        };
        let json = serde_json::to_string(&artifact).unwrap();
        let clf = IntentClassifier::from_json(&json).unwrap();
        let pred = clf.predict(&[0.98, 0.02, 0.0]).unwrap();
        assert_eq!(pred.tactic_id, "TA0002");
        assert!(pred.confidence > 0.7);
    }

    #[test]
    fn transition_matrix_rows_normalize_and_parse() {
        let classes = vec!["TA0002".into(), "TA0004".into(), "TA0007".into()];
        let sessions = vec![
            vec!["TA0007".into(), "TA0002".into(), "TA0004".into()],
            vec!["TA0007".into(), "TA0002".into()],
        ];
        let matrix = build_transition_matrix(&sessions, &classes);
        for (from, row) in &matrix {
            let sum: f64 = row.values().sum();
            assert!((sum - 1.0).abs() < 0.01, "row {from} sum={sum}");
        }
        let json = serde_json::to_string(&matrix).unwrap();
        let tm = TransitionModel::from_json(&json).unwrap();
        let next = tm.next_tactics("TA0007", 2);
        assert_eq!(next[0].tactic_id, "TA0002");
    }
}
